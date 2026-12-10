"""One private socket, exclusive test IPC segment and disposable PHP CLI writer."""
import json
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]


class LocalGateLog:
    def __init__(self, directory):
        self.dir = directory
        self.key = secrets.randbelow(0x70000000) + 1
        self.sock = directory / 'events.sock'
        self.settings = dict(log_socket=str(self.sock), log_loss_key=self.key)
        self.config = directory / 'config.php'
        self.writer = directory / 'gate-log.php'
        self.process = None
        self.owns_segment = False
        linked = subprocess.check_output(['php', '-n', '-m']).decode().splitlines()
        self.php = ['php', '-n']
        # -n isolates the fixture from the host php.ini. PHP 7 distributions
        # can ship JSON as a shared library, and PHP 7.0 requires the .so suffix.
        for module in ('json', 'filter', 'hash', 'ctype', 'sockets', 'shmop'):
            if module not in linked:
                self.php.extend(['-d', 'extension=' + module + '.so'])
        self.php.extend(['-d', 'allow_url_fopen=0', '-d', 'open_basedir=' + str(directory)])

    def command(self, op):
        return self.php + [str(self.writer), op, str(self.config)]

    def init(self):
        shutil.copyfile(str(ROOT / 'src/gate-log.php'), str(self.writer))
        # 'init' is exclusive: never reuse or remove a pre-existing segment.
        subprocess.run(self.command('init'), check=True, timeout=5)
        self.owns_segment = True

    def start(self, **kwargs):
        self.process = subprocess.Popen(self.command('serve'), stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, **kwargs)
        if not select.select([self.process.stdout], [], [], 5)[0] or self.process.stdout.readline() != b'ready\n':
            raise RuntimeError('Local log writer did not become ready')

    def stats(self):
        return json.loads(subprocess.check_output(self.command('stats'), timeout=5))

    def wait(self, **expected):
        deadline = time.monotonic() + 5
        while True:
            result = self.stats()
            if all(result[k] == v for k, v in expected.items()):
                return result
            if time.monotonic() >= deadline:
                raise AssertionError('Expected {}, got {}'.format(expected, result))
            time.sleep(.01)

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.communicate(timeout=5)
            self.process = None

    def close(self):
        self.stop()
        if self.owns_segment:
            subprocess.run(self.php + ['-r', '$s=shmop_open((int)$argv[1],"w",0,0);'
                                       'exit($s && shmop_read($s,0,8)==="IMLOSS1!" && shmop_delete($s) ? 0 : 1);',
                                       str(self.key)], check=True, timeout=5)
            self.owns_segment = False
