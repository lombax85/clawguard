const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');

const {
  analyzeSshCommand,
  buildRemoteCommand,
  detectLiteralSecret,
  findSecretPlaceholders,
  MAX_SSH_COMMAND_LENGTH,
  parseCommandSecrets,
  shellSingleQuote,
  SshCommandError,
  validateSshCommandShape,
} = require('../dist/ssh-command');

function literal(command) {
  return detectLiteralSecret(command, findSecretPlaceholders(command));
}

test('command shape: printable ASCII only, bounded, never empty', () => {
  assert.equal(validateSshCommandShape('df -h'), 'df -h');
  assert.equal(validateSshCommandShape('x'.repeat(MAX_SSH_COMMAND_LENGTH)).length, MAX_SSH_COMMAND_LENGTH);
  for (const bad of [
    undefined, '', '   ', 'x'.repeat(MAX_SSH_COMMAND_LENGTH + 1),
    'ls\nrm -rf /', 'ls\trm', 'echo \u001b[2J', 'ls /citt\u00e0',
    'echo safe\u202e', 'rm\u200b -rf /', '\u0435cho cyrillic',
  ]) {
    assert.throws(() => validateSshCommandShape(bad), SshCommandError, JSON.stringify(bad));
  }
});

test('placeholders: quoting context is tracked and single quotes are refused', () => {
  const found = findSecretPlaceholders('a {{secret:one}} "b {{secret:two}}" c\\"{{secret:three}}');
  assert.deepEqual(found.map((item) => [item.name, item.context]), [
    ['one', 'unquoted'], ['two', 'double'], ['three', 'unquoted'],
  ]);
  assert.throws(() => findSecretPlaceholders("echo '{{secret:x}}'"), /single quotes/);
  assert.throws(() => findSecretPlaceholders("echo $'{{secret:x}}'"), /single quotes/);
  assert.throws(() => findSecretPlaceholders('echo {{secret:bad name}}'), /malformed/);
  assert.throws(() => findSecretPlaceholders('echo {{ secret:x }}'), /malformed/);
  assert.throws(() => findSecretPlaceholders('echo {{SECRET:x}}'), /malformed/);
  // Ordinary Go/Docker templates are not placeholders.
  assert.deepEqual(findSecretPlaceholders("docker ps --format '{{.Names}} {{.Status}}'"), []);
  // A double quote inside single quotes does not open a double-quoted context.
  assert.deepEqual(findSecretPlaceholders(`echo '"' {{secret:x}}`).map((item) => item.context), ['unquoted']);
});

test('literal secrets are detected; placeholders and server-side variables are not', () => {
  for (const command of [
    'mysql -u app -psupersecret -e "select 1"',
    'PGPASSWORD=hunter2 psql -h db',
    'curl --token abc123 https://x',
    'deploy --password=abc',
    'curl -H "Authorization: Bearer abcdefghijklmnop" https://x',
    'curl -u admin:hunter2 https://x',
    'git clone https://user:hunter2@example.com/repo.git',
    'echo ghp_abcdefghijklmnopqrstuvwxyz0123456789',
    'aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP',
    'echo -----BEGIN OPENSSH PRIVATE KEY-----',
  ]) {
    assert.ok(literal(command), command);
  }
  for (const command of [
    'df -h',
    'mkdir -p /srv/app && ls -la',
    'docker run -p8080:80 nginx',
    'mysql -u app -p{{secret:db}} -e "select 1"',
    'mysql --defaults-extra-file=~/.my.cnf -e "select 1"',
    'PGPASSWORD={{secret:db}} psql -h db',
    'PGPASSWORD="$DB_PASS" psql -h db',
    'curl -H "Authorization: Bearer {{secret:api}}" https://x',
    'curl -H "Authorization: Bearer $TOKEN" https://x',
    'deploy --password {{secret:x}} --host y',
    'git clone https://example.com/repo.git',
    "docker ps --format '{{.Names}}'",
  ]) {
    assert.equal(literal(command), undefined, command);
  }
  assert.throws(() => analyzeSshCommand('mysql -pabc'), /literal secret \(MySQL inline password\)/);
});

test('analysis returns the verbatim command, its SHA-256 and unique secret names', () => {
  const { summary } = analyzeSshCommand('a {{secret:db}} {{secret:api}} {{secret:db}}');
  assert.equal(summary.command, 'a {{secret:db}} {{secret:api}} {{secret:db}}');
  assert.match(summary.sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(summary.secretNames, ['db', 'api']);
});

test('remote command binds secrets to unguessable variables and never re-parses values', () => {
  const hostile = `it's "quoted"; touch /tmp/never; $(id) \`id\` \\ #`;
  const command = `printf '%s|%s|%s' {{secret:v}} "x{{secret:v}}y" "$(printf '%s' "{{secret:v}}")"`;
  const placeholders = findSecretPlaceholders(command);
  const remote = buildRemoteCommand(command, placeholders, { v: hostile }, 'abcdef0123456789');
  assert.ok(remote.startsWith(`_cg_abcdef0123456789_1=${shellSingleQuote(hostile)}; `));
  assert.equal(remote.includes('{{secret:'), false);
  const output = execFileSync('/bin/sh', ['-c', remote], { encoding: 'utf8' });
  assert.equal(output, `${hostile}|x${hostile}y|${hostile}`);

  assert.equal(buildRemoteCommand('df -h', [], {}), 'df -h');
  assert.throws(() => buildRemoteCommand('a {{secret:missing}}',
    findSecretPlaceholders('a {{secret:missing}}'), {}), /missing/);
  const a = buildRemoteCommand('a {{secret:v}}', findSecretPlaceholders('a {{secret:v}}'), { v: 'x' });
  const b = buildRemoteCommand('a {{secret:v}}', findSecretPlaceholders('a {{secret:v}}'), { v: 'x' });
  assert.notEqual(a, b, 'variable names are random per request');
});

test('command secret maps are validated', () => {
  assert.deepEqual({ ...parseCommandSecrets({ db_prod: 'pw', 'api-key': 'k' }) }, { db_prod: 'pw', 'api-key': 'k' });
  for (const bad of [null, [], 'x', { 'bad name': 'x' }, { ok: '' }, { ok: 'a\nb' }, { ok: 1 }]) {
    assert.equal(parseCommandSecrets(bad), undefined, JSON.stringify(bad));
  }
});
