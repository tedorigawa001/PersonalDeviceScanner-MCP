'use strict';
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const launcher = require('../launcher.js');

const ROOT = path.resolve(__dirname, '..', '..');
const LOCK_FILES = ['requirements-agent.lock', ...['darwin-arm64-cp315', 'darwin-x86_64-cp314', 'linux-aarch64-cp314', 'linux-aarch64-cp315', 'linux-x86_64-cp314', 'linux-x86_64-cp315', 'windows-amd64-cp314']
  .map((name) => path.join('profiles', name, 'requirements-agent.lock'))];

function interpreter(os_, architecture, python, implementation = 'CPython') {
  return { os: os_, architecture, python, implementation, executable: '/opt/python/bin/python3' };
}

test('bundled locks record their environment and pin every package with a hash', () => {
  const locks = launcher.readLocks(ROOT);
  assert.deepEqual(locks.map((lock) => lock.file), LOCK_FILES);
  for (const lock of locks) {
    assert.ok(['Darwin', 'Linux', 'Windows'].includes(lock.environment.os), lock.file);
    assert.ok(lock.pins.length > 20, lock.file);
    assert.ok(lock.pins.every((pin) => /^[0-9a-f]{64}$/.test(pin.sha256)), lock.file);
  }
});

test('a lock line in an unexpected form is refused', () => {
  const header = '# Python/OS: {"os": "Linux", "architecture": "x86_64", "implementation": "CPython", "python": "3.14.8"}\n';
  assert.throws(() => launcher.parseLock('x.lock', `${header}mcp>=1.0\n`), launcher.LauncherError);
  assert.throws(() => launcher.parseLock('x.lock', 'mcp==1.30.0\n'), launcher.LauncherError);
  assert.throws(() => launcher.parseLock('x.lock', `${header}mcp==1.30.0 --index-url=https://example.com\n`),
    launcher.LauncherError);
});

test('CPython of the same OS, CPU and minor version gets hash-checked packages', () => {
  const locks = launcher.readLocks(ROOT);
  for (const lock of locks) {
    const { os: system, architecture } = lock.environment;
    const choice = launcher.chooseEnvironment([interpreter(system, architecture, lock.environment.python)], locks);
    assert.equal(choice.lock, lock);
    assert.equal(choice.hashed, true);
  }
});

test('other Python versions and CPUs get the same versions without hash checks', () => {
  const locks = launcher.readLocks(ROOT);
  const older = launcher.chooseEnvironment([interpreter('Darwin', 'arm64', '3.12.9')], locks);
  assert.equal(older.lock.file, LOCK_FILES[0]);
  assert.equal(older.hashed, false);
  const arm = launcher.chooseEnvironment([interpreter('Linux', 'aarch64', '3.13.0')], locks);
  assert.equal(arm.lock.file, path.join('profiles', 'linux-aarch64-cp314', 'requirements-agent.lock'));
  assert.equal(arm.hashed, false);
  assert.match(launcher.requirements(arm), /^mcp==1\.30\.0$/m);
  assert.doesNotMatch(launcher.requirements(arm), /--hash/);
  const latest = launcher.chooseEnvironment([interpreter('Darwin', 'x86_64', '3.15.1')], locks);
  assert.equal(latest.lock.file, path.join('profiles', 'darwin-x86_64-cp314', 'requirements-agent.lock'));
  assert.equal(latest.hashed, false); // Existing snapshots describe CPython 3.14 wheels.
  assert.match(launcher.requirements(launcher.chooseEnvironment([interpreter('Linux', 'x86_64', '3.14.8')], locks)),
    /^mcp==1\.30\.0 --hash=sha256:[0-9a-f]{64}$/m);
});

test('an interpreter that allows hash checks is preferred over an earlier one', () => {
  const locks = launcher.readLocks(ROOT);
  const choice = launcher.chooseEnvironment([interpreter('Windows', 'AMD64', '3.12.3'),
    interpreter('Windows', 'AMD64', '3.15.1'),
    interpreter('Windows', 'AMD64', '3.14.8')], locks);
  assert.equal(choice.info.python, '3.14.8');
  assert.equal(choice.hashed, true);
});

function discoveryProbes(context, platform, answers, overrides = {}) {
  const paths = platform === 'win32' ? path.win32 : path.posix;
  const env = { PATH: platform === 'win32' ? 'C:\\test-python' : '/test-python', ...overrides };
  const calls = [];
  // Only the OS boundaries are simulated: candidate generation, PATH resolution,
  // isolated probing, JSON parsing and interpreter/lock selection all run normally.
  context.mock.method(fs, 'statSync', () => ({ isFile: () => true }));
  context.mock.method(fs, 'accessSync', () => {});
  context.mock.method(childProcess, 'spawnSync', (command, args, options) => {
    if (platform === 'win32' && path.win32.basename(command) === 'powershell.exe') {
      return { status: 0, stdout: 'private\n' }; // OS ACLs are tested separately.
    }
    calls.push({ command, args, options });
    const key = paths.basename(command).toLowerCase() === 'py.exe' ? args[0] : paths.basename(command);
    const answer = answers[key];
    return answer === undefined ? { status: 1, stdout: '' }
      : typeof answer === 'string' ? { status: 0, stdout: answer }
        : { status: 0, stdout: JSON.stringify(answer) };
  });
  return { env, calls };
}

for (const [platform, system, cpu] of [['darwin', 'Darwin', 'x86_64'],
  ['win32', 'Windows', 'AMD64']]) {
  test(`Python discovery on ${platform} ${cpu} probes past 3.15 and stops at hash-matching 3.14`, (context) => {
    const locks = launcher.readLocks(ROOT);
    const keys = platform === 'win32' ? ['-3.15', '-3.14'] : ['python3.15', 'python3.14'];
    const { env, calls } = discoveryProbes(context, platform, {
      [keys[0]]: interpreter(system, cpu, '3.15.1'), [keys[1]]: interpreter(system, cpu, '3.14.9'),
    });
    const choice = launcher.findEnvironment(locks, env, platform);
    assert.equal(choice.info.python, '3.14.9');
    assert.equal(choice.hashed, true);
    assert.equal(choice.lock.environment.os, system);
    assert.deepEqual(calls.map((call) => platform === 'win32' ? call.args[0] : path.basename(call.command)), keys);
    for (const call of calls) {
      assert.deepEqual(call.args.slice(platform === 'win32' ? 1 : 0, platform === 'win32' ? 3 : 2), ['-I', '-c']);
      assert.equal(call.options.env.PYTHON_MANAGER_AUTOMATIC_INSTALL, 'false');
    }
  });
}

test('discovery retains 3.15 without hashes when no matching interpreter is installed', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.15': interpreter('Linux', 'riscv64', '3.15.1'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.info.python, '3.15.1');
  assert.equal(choice.hashed, false);
  assert.equal(calls.length, launcher.pythonCandidates(env, 'linux').length);
});

test('Linux aarch64 discovery chooses hash-matching 3.15 before installed 3.14', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.15': interpreter('Linux', 'aarch64', '3.15.2'),
    'python3.14': interpreter('Linux', 'aarch64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.info.python, '3.15.2');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, path.join('profiles', 'linux-aarch64-cp315', 'requirements-agent.lock'));
  assert.equal(calls.length, 1, 'stop after the first hash-matching interpreter');
});

test('Linux aarch64 keeps hash-matching 3.14 when 3.15 is absent', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.14': interpreter('Linux', 'aarch64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, path.join('profiles', 'linux-aarch64-cp314', 'requirements-agent.lock'));
  assert.equal(calls.length, 2);
});

test('Linux x86_64 discovery chooses hash-matching 3.15 before installed 3.14', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.15': interpreter('Linux', 'x86_64', '3.15.2'),
    'python3.14': interpreter('Linux', 'x86_64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.info.python, '3.15.2');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, path.join('profiles', 'linux-x86_64-cp315', 'requirements-agent.lock'));
  assert.equal(calls.length, 1, 'stop after the first hash-matching interpreter');
});

test('Linux x86_64 keeps hash-matching 3.14 when 3.15 is absent', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.14': interpreter('Linux', 'x86_64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, path.join('profiles', 'linux-x86_64-cp314', 'requirements-agent.lock'));
  assert.equal(calls.length, 2);
});

test('macOS arm64 discovery chooses hash-matching 3.15 before installed 3.14', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'darwin', {
    'python3.15': interpreter('Darwin', 'arm64', '3.15.2'),
    'python3.14': interpreter('Darwin', 'arm64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'darwin');
  assert.equal(choice.info.python, '3.15.2');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, path.join('profiles', 'darwin-arm64-cp315', 'requirements-agent.lock'));
  assert.equal(calls.length, 1, 'stop after the first hash-matching interpreter');
});

test('macOS arm64 keeps hash-matching 3.14 when 3.15 is absent', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'darwin', {
    'python3.14': interpreter('Darwin', 'arm64', '3.14.10'),
  });
  const choice = launcher.findEnvironment(locks, env, 'darwin');
  assert.equal(choice.hashed, true);
  assert.equal(choice.lock.file, 'requirements-agent.lock');
  assert.equal(calls.length, 2);
});

test('discovery skips malformed and unsupported probes before selecting 3.14', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'linux', {
    'python3.15': 'not JSON', 'python3.14': interpreter('Linux', 'x86_64', '3.14.9', 'PyPy'),
    'python3.13': interpreter('Linux', 'x86_64', '3.10.9'),
    'python3.12': interpreter('Linux', 'x86_64', '3.14.9'),
  });
  const choice = launcher.findEnvironment(locks, env, 'linux');
  assert.equal(choice.hashed, true);
  assert.equal(choice.info.python, '3.14.9');
  assert.equal(calls.length, 4);
});

test('an absolute Python override is the only interpreter discovered, even without matching hashes', (context) => {
  const locks = launcher.readLocks(ROOT);
  const python = path.resolve('chosen-python');
  const { env, calls } = discoveryProbes(context, process.platform, {
    [path.basename(python)]: interpreter('Darwin', 'x86_64', '3.15.1'),
  }, { PC_SCANNER_PYTHON: python });
  const choice = launcher.findEnvironment(locks, env);
  assert.equal(choice.info.python, '3.15.1');
  assert.equal(choice.hashed, false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, python);
});

test('missing Windows Python stops discovery without allowing automatic installation', (context) => {
  const locks = launcher.readLocks(ROOT);
  const { env, calls } = discoveryProbes(context, 'win32', {}, { PYTHON_MANAGER_AUTOMATIC_INSTALL: 'true' });
  assert.equal(launcher.findEnvironment(locks, env, 'win32'), null);
  assert.equal(calls.length, launcher.pythonCandidates(env, 'win32').length);
  assert.ok(calls.every((call) => call.options.env.PYTHON_MANAGER_AUTOMATIC_INSTALL === 'false'));
});

test('setup uses automatic discovery to reuse the preferred hash-matching environment', (context) => {
  const locks = launcher.readLocks(ROOT);
  const platform = process.platform;
  const system = { darwin: 'Darwin', linux: 'Linux', win32: 'Windows' }[platform];
  const cpu = platform === 'win32' ? 'AMD64' : 'x86_64';
  const old = interpreter(system, cpu, '3.14.9');
  const newer = interpreter(system, cpu, '3.15.1');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-discover-'));
  const choice = launcher.chooseEnvironment([newer, old], locks);
  const name = launcher.environmentName(choice, launcher.sourceFiles(ROOT),
    JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
  fs.mkdirSync(path.join(root, name));
  fs.writeFileSync(path.join(root, name, 'environment.json'), '{}');
  const keys = platform === 'win32' ? ['-3.15', '-3.14'] : ['python3.15', 'python3.14'];
  const { env, calls } = discoveryProbes(context, platform, { [keys[0]]: newer, [keys[1]]: old });
  let diagnostic = '';
  context.mock.method(process.stderr, 'write', (text) => { diagnostic += text; return true; });
  const saved = new Map(['PATH', 'PC_SCANNER_PYTHON', 'PC_SCANNER_CACHE_DIR'].map((key) => [key, process.env[key]]));
  try {
    process.env.PATH = env.PATH;
    delete process.env.PC_SCANNER_PYTHON;
    process.env.PC_SCANNER_CACHE_DIR = root;
    launcher.main(['setup']);
    assert.equal(calls.length, choice.info.python === newer.python ? 1 : 2,
      'setup must reuse the matching environment without invoking pip');
    assert.ok(diagnostic.includes(`ready: ${path.join(root, name)}`));
  } finally {
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('looking for Python never lets Windows install one', () => {
  // Found in the vulnerability check of 2026-10-24: the Python install manager installs a missing
  // runtime when none is installed yet, so probing `py -3.15` could install Python unasked.
  const options = launcher.probeOptions({ PATH: '/usr/bin', PYTHON_MANAGER_AUTOMATIC_INSTALL: 'true' });
  assert.equal(options.env.PYTHON_MANAGER_AUTOMATIC_INSTALL, 'false');
  assert.equal(options.env.PATH, '/usr/bin');
  assert.deepEqual(options.stdio, ['ignore', 'pipe', 'ignore']);
  assert.equal(options.timeout, 15000);
});

test('each interpreter is probed with those options', (context) => {
  const calls = [];
  context.mock.method(childProcess, 'spawnSync', (command, args, options) => {
    calls.push({ command, args, options });
    return { status: 0, stdout: JSON.stringify({ python: '3.14.8', executable: path.resolve('/opt/python3') }) };
  });
  const probe = path.resolve('/opt/py');
  const info = launcher.describe([probe, '-3.15']);
  assert.equal(info.python, '3.14.8');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, probe);
  assert.deepEqual(calls[0].args.slice(0, 3), ['-3.15', '-I', '-c']);
  assert.equal(calls[0].options.env.PYTHON_MANAGER_AUTOMATIC_INSTALL, 'false');
});

test('the hint names a hash-checked CPython only where a lock exists', () => {
  const locks = launcher.readLocks(ROOT);
  const latest = launcher.chooseEnvironment([interpreter('Darwin', 'x86_64', '3.15.1')], locks);
  assert.match(launcher.unhashedNote(latest, locks), /without hash checks \(use CPython 3\.14 for hash-checked installs\)$/);
  const arm = launcher.chooseEnvironment([interpreter('Linux', 'aarch64', '3.13.2')], locks);
  assert.equal(arm.lock.file, path.join('profiles', 'linux-aarch64-cp314', 'requirements-agent.lock'));
  assert.equal(arm.hashed, false);
  assert.match(launcher.unhashedNote(arm, locks), /use CPython 3\.14 for hash-checked installs/);
  // No lock for these CPUs, so no CPython would install with hash checks there.
  for (const [system, architecture] of [['Linux', 'riscv64'], ['Windows', 'ARM64']]) {
    const choice = launcher.chooseEnvironment([interpreter(system, architecture, '3.14.8')], locks);
    assert.equal(choice.hashed, false);
    const note = launcher.unhashedNote(choice, locks);
    assert.match(note, /without hash checks$/);
    assert.doesNotMatch(note, /use CPython/);
  }
});

test('unsupported interpreters and systems are refused', () => {
  const locks = launcher.readLocks(ROOT);
  assert.equal(launcher.chooseEnvironment([interpreter('Linux', 'x86_64', '3.10.14')], locks), null);
  assert.equal(launcher.chooseEnvironment([interpreter('Linux', 'x86_64', '3.14.0', 'PyPy')], locks), null);
  assert.equal(launcher.chooseEnvironment([interpreter('FreeBSD', 'amd64', '3.14.0')], locks), null);
  assert.equal(launcher.chooseEnvironment([], locks), null);
});

test('the environment folder changes with anything that goes into it', () => {
  const locks = launcher.readLocks(ROOT);
  const choice = launcher.chooseEnvironment([interpreter('Linux', 'x86_64', '3.14.8')], locks);
  const sources = launcher.sourceFiles(ROOT);
  const name = launcher.environmentName(choice, sources, '0.1.0');
  assert.match(name, /^0\.1\.0-[0-9a-f]{16}$/);
  assert.equal(launcher.environmentName(choice, sources, '0.1.0'), name);
  const changed = [
    launcher.environmentName(choice, sources, '0.1.1'),
    launcher.environmentName({ ...choice, info: { ...choice.info, python: '3.14.9' } }, sources, '0.1.0'),
    launcher.environmentName({ ...choice, lock: { ...choice.lock, text: `${choice.lock.text}\n` } }, sources, '0.1.0'),
    launcher.environmentName({ ...choice, hashed: false }, sources, '0.1.0'),
    launcher.environmentName(choice, [...sources.slice(1), { ...sources[0], data: Buffer.from('changed') }], '0.1.0'),
  ];
  assert.equal(new Set([name, ...changed]).size, changed.length + 1);
});

test('the cache folder follows each OS, and an override must be absolute', () => {
  const home = path.join(path.sep, 'home', 'someone');
  assert.equal(launcher.cacheRoot({}, 'darwin', home), path.join(home, 'Library', 'Caches', 'personal-device-scanner-mcp'));
  assert.equal(launcher.cacheRoot({}, 'linux', home), path.join(home, '.cache', 'personal-device-scanner-mcp'));
  assert.equal(launcher.cacheRoot({ XDG_CACHE_HOME: 'relative' }, 'linux', home),
    path.join(home, '.cache', 'personal-device-scanner-mcp'));
  const windowsHome = 'C:\\Users\\someone';
  assert.equal(launcher.cacheRoot({ LOCALAPPDATA: `${windowsHome}\\Local` }, 'win32', windowsHome),
    path.join(`${windowsHome}\\Local`, 'personal-device-scanner-mcp'));
  // A root-relative folder depends on the current drive, so the profile's AppData is used instead.
  assert.equal(launcher.cacheRoot({ LOCALAPPDATA: '\\Local' }, 'win32', windowsHome),
    path.join(windowsHome, 'AppData', 'Local', 'personal-device-scanner-mcp'));
  assert.throws(() => launcher.cacheRoot({ PC_SCANNER_CACHE_DIR: 'cache' }, 'linux', home), launcher.LauncherError);
  assert.throws(() => launcher.cacheRoot({ PC_SCANNER_CACHE_DIR: '\\cache' }, 'win32', windowsHome), launcher.LauncherError);
  // An empty home would put the environments in whatever folder the client starts the launcher in.
  assert.throws(() => launcher.cacheRoot({}, 'linux', ''), launcher.LauncherError);
});

test('pip reads no configuration file and no PIP_ variables', () => {
  // A pip.ini or PIP_REQUIREMENT could add packages, with their own hashes, to a hash-checked install.
  const env = { PATH: '/usr/bin', PIP_CONFIG_FILE: '/shared/pip.ini', pip_requirement: 'x.txt', HTTPS_PROXY: 'http://proxy' };
  assert.deepEqual(launcher.pipEnvironment(env, 'linux'), { PATH: '/usr/bin', HTTPS_PROXY: 'http://proxy', PIP_CONFIG_FILE: '/dev/null' });
  assert.equal(launcher.pipEnvironment(env, 'win32').PIP_CONFIG_FILE, 'nul');
});

test('an environment holding anything beyond the lock is refused', () => {
  const choice = { lock: launcher.parseLock('lock', '# Python/OS: {}\nmcp==1.30.0\nPyJWT==2.15.1\npywin32==312\n') };
  const exact = { distributions: [['mcp', '1.30.0', []], ['pyjwt', '2.15.1', []], ['pywin32', '312', ['pywin32.pth']],
    ['pip', '26.2.2', []]], pth: ['pywin32.pth'] };
  assert.deepEqual(launcher.unexpectedPackages(choice, exact), [], 'a pinned package may install its own .pth');
  assert.deepEqual(launcher.unexpectedPackages(choice, { distributions: [...exact.distributions,
    ['setuptools', '65.5.0', ['distutils-precedence.pth']]], pth: ['distutils-precedence.pth', 'pywin32.pth'] }), [],
  'Python 3.11 venv adds setuptools');
  assert.deepEqual(launcher.unexpectedPackages(choice, { distributions: [...exact.distributions, ['evilpkg', '1.0', ['evilpkg.pth']]],
    pth: ['evilpkg.pth', 'pywin32.pth'] }), ['evilpkg 1.0', 'evilpkg.pth']);
  assert.deepEqual(launcher.unexpectedPackages(choice, { ...exact, pth: ['planted.pth', 'pywin32.pth'] }), ['planted.pth'],
    'a .pth that no package installed');
  assert.deepEqual(launcher.unexpectedPackages(choice, { distributions: [['mcp', '1.29.0', []], ['pywin32', '312', []],
    ['pip', '26.2.2', []]], pth: [] }), ['mcp 1.29.0', 'pyjwt missing']);
});

test('environments are reused only from private folders', { skip: process.platform === 'win32' && 'POSIX owner and mode' }, (context) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-private-'));
  context.after(() => fs.rmSync(root, { recursive: true, force: true }));
  launcher.requirePrivate(root);
  fs.chmodSync(root, 0o777);
  assert.throws(() => launcher.requirePrivate(root), launcher.LauncherError);
  fs.chmodSync(root, 0o700);
  fs.symlinkSync(root, path.join(root, 'link'));
  assert.throws(() => launcher.requirePrivate(path.join(root, 'link')), launcher.LauncherError);
});

function mockWindowsCacheCheck(context, replies) {
  const saved = process.env.SystemRoot;
  process.env.SystemRoot = 'C:\\Windows';
  context.after(() => {
    if (saved === undefined) delete process.env.SystemRoot; else process.env.SystemRoot = saved;
  });
  const calls = [];
  context.mock.method(childProcess, 'spawnSync', (command, args, options) => {
    assert.equal(command, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
    assert.deepEqual(args.slice(0, 4), ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand']);
    assert.equal(Buffer.from(args[4], 'base64').toString('utf16le'),
      fs.readFileSync(path.join(ROOT, 'npm', 'windows-cache.ps1'), 'utf8'));
    calls.push([options.env.PC_SCANNER_ACL_MODE, options.env.PC_SCANNER_ACL_PATH]);
    return replies.shift();
  });
  return calls;
}

test('Windows cache verifies the root and the entire environment for reuse and for a new build', (context) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-windows-acl-'));
  context.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const name = "cache [test]'";
  const environment = path.join(root, name);
  fs.mkdirSync(environment);
  fs.writeFileSync(path.join(environment, 'environment.json'), '{}');
  const success = { status: 0, stdout: 'private\r\n' };
  const calls = mockWindowsCacheCheck(context, [success, success, success, success]);
  const actual = launcher.prepareEnvironment(root, name, () => assert.fail('A verified environment should be reused'), 'win32');
  assert.equal(actual, environment);
  const fresh = path.join(root, 'fresh');
  assert.equal(launcher.prepareEnvironment(root, 'fresh', () => {
    assert.deepEqual(calls.at(-1), ['prepare', root]);
    fs.mkdirSync(fresh);
    fs.writeFileSync(path.join(fresh, 'environment.json'), '{}');
  }, 'win32'), fresh);
  assert.deepEqual(calls, [['prepare', root], ['tree', environment], ['prepare', root], ['tree', fresh]]);
});

test('Windows refuses an unverified cache before setup and never reuses an unverified environment', (context) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-windows-acl-'));
  context.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const success = { status: 0, stdout: 'private\n' };
  const refused = { status: 1, stdout: '' };
  const calls = mockWindowsCacheCheck(context, [refused, success, refused, success,
    { status: 0, stdout: 'unexpected' }, success, { error: new Error('timeout'), status: null, stdout: null }]);
  const build = () => assert.fail('An unverified cache or existing environment should not trigger a build');
  assert.throws(() => launcher.prepareEnvironment(root, 'absent', build, 'win32'), /Cannot verify Windows cache/);
  const environment = path.join(root, 'existing');
  fs.mkdirSync(environment);
  fs.writeFileSync(path.join(environment, 'environment.json'), '{}');
  for (let i = 0; i < 3; i++) {
    assert.throws(() => launcher.prepareEnvironment(root, 'existing', build, 'win32'), /Cannot verify Windows cache/);
  }
  assert.deepEqual(calls, [['prepare', root], ['prepare', root], ['tree', environment],
    ['prepare', root], ['tree', environment], ['prepare', root], ['tree', environment]]);
  assert.equal(fs.readFileSync(path.join(environment, 'environment.json'), 'utf8'), '{}');
});

test('a Windows refusal gives the reason from the verifier, PowerShell, its exit code or a timeout', (context) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-windows-acl-'));
  context.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const script = fs.readFileSync(path.join(ROOT, 'npm', 'windows-cache.ps1'), 'utf8');
  assert.match(script, /\$line = 'refused: ' \+/);
  // UTF-8 on the raw handle, not the console code page, so a non-ASCII folder name stays readable.
  assert.match(script, /\[Text\.Encoding\]::UTF8\.GetBytes\(\$line\)[\s\S]*\[Console\]::OpenStandardError\(\)/);
  assert.doesNotMatch(script, /\[Console\]::Error\b/);
  const cases = [
    [{ status: 1, stdout: '', stderr: 'refused: Another account S-1-1-0 can change cache entry C:\\cache\\x '
      + '(access 0x00000002, flags None)\r\n' },
    /cannot modify\. Reason: Another account S-1-1-0 can change cache entry C:\\cache\\x \(access 0x00000002, flags None\)$/],
    [{ status: 1, stdout: '', stderr: '#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
      + '<S S="Error">Missing closing &apos;}&apos;_x000D__x000A_</S></Objs>' }, /Reason: PowerShell exited with 1: Missing closing '}'$/],
    [{ status: 3221225477, stdout: '', stderr: '' }, /Reason: PowerShell exited with 3221225477$/],
    [{ status: 0, stdout: 'unexpected', stderr: '' }, /Reason: PowerShell did not confirm the folder$/],
    [{ error: Object.assign(new Error('spawnSync powershell.exe ETIMEDOUT'), { code: 'ETIMEDOUT' }), status: null, stdout: null },
      /Reason: PowerShell did not finish \(ETIMEDOUT\)$/],
    [{ status: 1, stdout: '', stderr: "refused: Untrusted owner 'S-1-5-21-1' of cache entry C:\\a\u001b[31m\u0007b\r\n" },
      /Reason: Untrusted owner 'S-1-5-21-1' of cache entry C:\\a \[31m b$/],
    [{ status: 1, stdout: '', stderr: `refused: ${'x'.repeat(500)}` }, new RegExp(`Reason: ${'x'.repeat(400)}\\.\\.\\.$`)],
    // A right-to-left override would show "exe.txt" as "txt.exe"; non-ASCII names are kept.
    [{ status: 1, stdout: '', stderr: 'refused: Untrusted owner of cache entry C:\\キャッシュ\\\u202eexe.txt\u200b\r\n' },
      /Reason: Untrusted owner of cache entry C:\\キャッシュ\\ exe\.txt$/],
  ];
  const calls = mockWindowsCacheCheck(context, cases.map(([reply]) => reply));
  for (const [, expected] of cases) {
    assert.throws(() => launcher.requirePrivate(root, 'win32'), (error) => {
      assert.ok(error instanceof launcher.LauncherError);
      assert.match(error.message, expected);
      assert.doesNotMatch(error.message, /[\u0000-\u001f\u007f-\u009f]|\p{Cf}/u);
      return true;
    });
  }
  assert.equal(calls.length, cases.length);
});

test('the Windows verifier compares byte-based ACL enums only as integers', () => {
  // Windows PowerShell 5 throws "Specified cast is not valid" for operators on byte-based enums (PowerShell issue 2310).
  const script = fs.readFileSync(path.join(ROOT, 'npm', 'windows-cache.ps1'), 'utf8');
  const value = String.raw`(?<!\[int\])(?:\$\w+\.(?:AceFlags|AceType)|\[Security\.AccessControl\.(?:AceFlags|AceType)\]::\w+)`;
  const operator = String.raw`-(?:band|bor|bxor|bnot|eq|ne|lt|le|gt|ge|in|notin|contains)\b`;
  assert.doesNotMatch(script, new RegExp(String.raw`${value}\s+${operator}`, 'i'));
  assert.doesNotMatch(script, new RegExp(String.raw`${operator}\s+${value}`, 'i'));
  assert.match(script, /\(\[int\]\$ace\.AceFlags -band \$inheritOnlyFlag\) -ne 0/);
});

test('Windows refuses folder names that Windows would read as another folder or a data stream', (context) => {
  // Windows drops a trailing dot or space from the last part of a path, so the verifier would check a twin folder.
  // .NET Framework, which the verifier uses, also trims a no-break space and U+0085.
  const calls = mockWindowsCacheCheck(context, [{ status: 0, stdout: 'private' }]);
  for (const folder of ['D:\\mcp-cache \\0.12.4-0123456789abcdef', 'D:\\mcp-cache.\\env', 'D:\\cache\\env. ',
    'D:\\cache:stream\\env', 'D:/cache /env', 'D:\\cache\u00a0\\env', 'D:\\cache\u0085\\env', 'D:\\cache\\env\u3000']) {
    assert.throws(() => launcher.requirePrivate(folder, 'win32', 'tree'),
      /Cannot verify Windows cache.*Reason: a folder name in the path ends in a dot or a space, or holds a colon\.$/);
  }
  assert.deepEqual(calls, []);
  // The same characters inside a name change nothing.
  launcher.requirePrivate(path.join(path.parse(os.tmpdir()).root, 'J. Doe', 'a\u00a0b', 'env'), 'win32', 'tree');
  assert.equal(calls.length, 1);
});

test('Windows rejects a drive alias that would hide parent folders from the ACL check', (context) => {
  const root = path.join(os.tmpdir(), 'pc-scanner-cache-test');
  const calls = mockWindowsCacheCheck(context, []);
  context.mock.method(fs.realpathSync, 'native', () => path.join(path.parse(root).root, 'backing-directory'));
  assert.throws(() => launcher.prepareEnvironment(root, 'cached', () => assert.fail('unexpected build'), 'win32'),
    /Cannot verify Windows cache.*Reason: the folder is not on a drive letter, or its drive is substituted/);
  assert.deepEqual(calls, []);
});

test('the Windows cache check protects environment files, accepts an Administrators owner and checks parent rights',
  { skip: process.platform !== 'win32' && 'native Windows ACLs' }, (context) => {
    const container = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-native-acl-'));
    context.after(() => fs.rmSync(container, { recursive: true, force: true }));
    const root = path.join(container, 'cache');
    const environment = path.join(root, 'environment');
    // A non-ASCII name must reach the refusal message intact, whatever the console code page.
    const entry = path.join(environment, 'エントリー-é.txt');
    fs.mkdirSync(environment, { recursive: true });
    fs.writeFileSync(entry, 'fixture');
    const icacls = path.win32.join(process.env.SystemRoot, 'System32', 'icacls.exe');
    const acl = (target, ...args) => {
      const result = childProcess.spawnSync(icacls, [target, ...args], { encoding: 'utf8', windowsHide: true });
      assert.equal(result.status, 0, result.stdout + result.stderr);
    };
    launcher.requirePrivate(environment, 'win32', 'tree');
    // A setup from an administrator session leaves Administrators as the owner; a normal session must still accept it.
    // Only an elevated run, as on CI, can hand the files to Administrators.
    const owner = childProcess.spawnSync(icacls, [environment, '/setowner', '*S-1-5-32-544', '/T'],
      { encoding: 'utf8', windowsHide: true });
    if (owner.status === 0) {
      launcher.requirePrivate(environment, 'win32', 'tree');
    } else {
      assert.notEqual(process.env.GITHUB_ACTIONS, 'true', `CI runs elevated: ${owner.stdout}${owner.stderr}`);
      context.diagnostic('not elevated, so an Administrators owner was not checked');
    }
    acl(entry, '/grant', '*S-1-1-0:(W)');
    // The verifier may print the temporary folder with its long name rather than the 8.3 name Node gave, so only the
    // end of the path is compared.
    assert.throws(() => launcher.requirePrivate(environment, 'win32', 'tree'), (error) => {
      assert.match(error.message, /Reason: Another account S-1-1-0 can change cache entry .*\\cache\\environment\\エントリー-é\.txt \(access /);
      return true;
    });
    acl(entry, '/remove:g', '*S-1-1-0');
    acl(container, '/grant', '*S-1-1-0:(AD)');
    launcher.requirePrivate(environment, 'win32', 'tree');
    assert.throws(() => launcher.requirePrivate(path.join(container, 'new-cache'), 'win32', 'prepare'), /Cannot verify Windows cache/);
    acl(container, '/remove:g', '*S-1-1-0');
    acl(container, '/grant', '*S-1-1-0:(DC)');
    assert.throws(() => launcher.requirePrivate(environment, 'win32', 'tree'), /Cannot verify Windows cache/);
  });

test('Python is found by fixed names, or only at an absolute path the owner set', () => {
  assert.deepEqual(launcher.pythonCandidates({}, 'win32').slice(0, 2), [['py', '-3.15'], ['py', '-3.14']]);
  assert.deepEqual(launcher.pythonCandidates({}, 'linux').slice(0, 2), [['python3.15'], ['python3.14']]);
  const absolute = path.resolve('opt', 'python3');
  assert.deepEqual(launcher.pythonCandidates({ PC_SCANNER_PYTHON: absolute }, 'linux'), [[absolute]]);
  assert.throws(() => launcher.pythonCandidates({ PC_SCANNER_PYTHON: 'python3' }, 'linux'), launcher.LauncherError);
});

test('Python is found only in absolute PATH folders, never in the current folder', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-path-'));
  const cwd = process.cwd();
  try {
    const name = process.platform === 'win32' ? 'python3.exe' : 'python3';
    const planted = path.join(base, 'planted');
    const real = path.join(base, 'real');
    for (const folder of [planted, real]) {
      fs.mkdirSync(folder);
      fs.writeFileSync(path.join(folder, name), '');
      fs.chmodSync(path.join(folder, name), 0o755);
    }
    process.chdir(planted);
    const delimiter = process.platform === 'win32' ? ';' : ':';
    // "." and an empty entry both mean the current folder; they are skipped.
    const env = { PATH: ['.', '', 'relative/bin', real].join(delimiter) };
    assert.equal(launcher.resolveOnPath('python3', env), path.join(real, name));
    assert.equal(launcher.resolveOnPath('python3', { PATH: ['.', ''].join(delimiter) }), null);
    assert.equal(launcher.resolveOnPath('python3', {}), null);
    const absolute = path.join(real, name);
    assert.equal(launcher.resolveOnPath(absolute, {}), absolute);
  } finally {
    process.chdir(cwd);
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('on POSIX a file that is not executable is not Python', { skip: process.platform === 'win32' }, () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-path-'));
  try {
    fs.writeFileSync(path.join(folder, 'python3'), '');
    fs.chmodSync(path.join(folder, 'python3'), 0o644);
    assert.equal(launcher.resolveOnPath('python3', { PATH: folder }), null);
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
});

test('only builds that were interrupted long ago are removed', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-scanner-cache-'));
  try {
    const old = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000);
    const names = { stale: '0.1.0-aaaaaaaaaaaaaaaa.build-123-0123abcd', fresh: '0.1.0-bbbbbbbbbbbbbbbb.build-456-89abcdef',
      ready: '0.1.0-cccccccccccccccc', other: 'notes.build-1-0123abcd.txt' };
    for (const name of Object.values(names)) fs.mkdirSync(path.join(root, name));
    for (const name of [names.stale, names.ready, names.other]) fs.utimesSync(path.join(root, name), old, old);
    launcher.removeStaleBuilds(root);
    assert.deepEqual(fs.readdirSync(root).sort(), [names.fresh, names.ready, names.other].sort());
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the npm package version matches the Python package', () => {
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  assert.equal(fs.readFileSync(path.join(ROOT, 'pyproject.toml'), 'utf8').match(/^version = "(.+)"$/m)[1], version);
  assert.equal(fs.readFileSync(path.join(ROOT, 'pc_scanner', '__init__.py'), 'utf8').match(/__version__ = "(.+)"/)[1],
    version);
});

test('the package holds only the launcher and its Windows verifier, the Python sources, the locks and the license', () => {
  const result = childProcess.spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'],
    { cwd: ROOT, encoding: 'utf8', shell: process.platform === 'win32' });
  assert.equal(result.status, 0, result.stderr);
  const files = JSON.parse(result.stdout)[0].files.map((file) => file.path).sort();
  const sources = fs.readdirSync(path.join(ROOT, 'pc_scanner')).filter((name) => name.endsWith('.py'))
    .map((name) => `pc_scanner/${name}`);
  assert.deepEqual(files, ['LICENSE', 'README.ja.md', 'README.md', 'npm/launcher.js', 'npm/windows-cache.ps1', 'package.json', ...sources,
    ...LOCK_FILES.map((file) => file.split(path.sep).join('/'))].sort());
});
