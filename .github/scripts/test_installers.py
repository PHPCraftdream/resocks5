"""Проверка установки и обновления работающего сервера только в GitHub CI."""

import collections
import contextlib
import hashlib
import io
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import tempfile
import threading
import zipfile


REPO = Path(__file__).resolve().parents[2]
WINDOWS = os.name == "nt"
OLD_NAME = re.compile(r"\.resocks5-old-[0-9a-f]{32}\.exe\Z")


LICENSES = ("LICENSE-MIT", "LICENSE-APACHE", "THIRD-PARTY-LICENSES.txt")
BINARY = "resocks5.exe" if WINDOWS else "resocks5"
PAYLOAD = b"not a real binary\n"


def installer(*arguments, environment=None):
    """Запустить установщик этой платформы и вернуть результат без проверки кода."""
    if WINDOWS:
        command = [
            "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(REPO / ".github/scripts/install.ps1"), *arguments,
        ]
    else:
        command = ["sh", str(REPO / ".github/scripts/install.sh"), *arguments]
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("RESOCKS5_")}
    clean.update(environment or {})
    return subprocess.run(command, cwd=REPO, env=clean, capture_output=True, timeout=300)


def flag(name):
    """`--base-url` на unix, `-BaseUrl` в PowerShell."""
    if WINDOWS:
        if name == "dir":
            return "-InstallDir"
        return "-" + "".join(part.capitalize() for part in name.split("-"))
    return "--" + name


def asset_name():
    machine = platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if WINDOWS:
        return f"resocks5-{'aarch64' if arm else 'x86_64'}-pc-windows-msvc.zip"
    if platform.system() == "Darwin":
        return f"resocks5-{'aarch64' if arm else 'x86_64'}-apple-darwin.tar.gz"
    return f"resocks5-{'aarch64' if arm else 'x86_64'}-unknown-linux-musl.tar.gz"


def fake_release(directory):
    """Каталог релиза с архивом этой платформы и sha256sums.txt."""
    directory.mkdir()
    archive = directory / asset_name()
    files = {BINARY: PAYLOAD, **{name: name.encode() for name in LICENSES}}
    if WINDOWS:
        with zipfile.ZipFile(archive, "w") as packed:
            for name, data in files.items():
                packed.writestr(name, data)
    else:
        with tarfile.open(archive, "w:gz") as packed:
            for name, data in files.items():
                member = tarfile.TarInfo("./" + name)
                member.size = len(data)
                packed.addfile(member, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (directory / "sha256sums.txt").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    return directory


def offline_options(root):
    """Параметры установщика без сети и без настоящего бинарника."""
    release = fake_release(root / "release")
    directory = root / "offline with spaces" / "bin"
    share = directory.parent / "share" / "resocks5"

    done = installer(flag("dir"), str(directory), flag("base-url"), str(release))
    assert done.returncode == 0, done
    assert (directory / BINARY).read_bytes() == PAYLOAD, "Установлен не тот файл."
    assert all((share / name).read_bytes() == name.encode() for name in LICENSES), "Нет лицензий."

    config = directory / "resocks5.main.ktav"
    config.write_bytes(b"keep\n")
    (directory / "mcp-jack").mkdir()
    removed = installer(flag("dir"), str(directory), flag("uninstall"))
    assert removed.returncode == 0, removed
    assert not (directory / BINARY).exists(), "Бинарник не удалён."
    assert not share.exists(), "Лицензии не удалены."
    assert config.read_bytes() == b"keep\n" and (directory / "mcp-jack").is_dir(), "Удалены данные."
    assert installer(flag("dir"), str(directory), flag("uninstall")).returncode == 0

    quiet = installer(flag("dir"), str(directory), flag("base-url"), str(release), flag("quiet"))
    assert quiet.returncode == 0 and not quiet.stdout.strip(), quiet

    by_env = root / "by env"
    done = installer(flag("base-url"), str(release), environment={"RESOCKS5_INSTALL_DIR": str(by_env)})
    assert done.returncode == 0 and (by_env / BINARY).is_file(), done

    unpacked = root / "unpacked"
    unpacked.mkdir()
    (unpacked / BINARY).write_bytes(b"from a directory\n")
    local = root / "local" / "bin"
    done = installer(flag("dir"), str(local), flag("from-dir"), str(unpacked))
    assert done.returncode == 0 and (local / BINARY).read_bytes() == b"from a directory\n", done

    refused = root / "refused"
    mixed = installer(flag("dir"), str(refused), flag("from-dir"), str(unpacked), flag("version"), "1.0.0")
    assert mixed.returncode != 0, "Несочетаемые параметры приняты."
    bad = installer(flag("dir"), str(refused), flag("version"), "1.0;rm")
    assert bad.returncode != 0, "Недопустимая версия принята."

    sums = release / "sha256sums.txt"
    good = sums.read_text(encoding="ascii")
    for broken in ("0" * 64 + f"  {asset_name()}\n", "0" * 64 + "  other.tar.gz\n"):
        sums.write_text(broken, encoding="ascii")
        failed = installer(flag("dir"), str(refused), flag("base-url"), str(release))
        assert failed.returncode != 0, "Установка без верной контрольной суммы."
        assert not (refused / BINARY).exists(), "Бинарник появился после отказа."
    sums.write_text(good, encoding="ascii")

    assert installer(flag("help")).returncode == 0
    if not WINDOWS:
        assert installer("--no-such-option").returncode == 2
    if WINDOWS and os.environ.get("GITHUB_ACTIONS"):
        add_to_path(root, release)


def add_to_path(root, release):
    """Только на одноразовой машине CI: меняет PATH пользователя в реестре."""
    import winreg

    def user_path():
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            return winreg.QueryValueEx(key, "Path")[0]

    directory = root / "on path"
    for _ in range(2):
        done = installer("-InstallDir", str(directory), "-BaseUrl", str(release), "-AddToPath")
        assert done.returncode == 0, done
    entries = [entry for entry in user_path().split(";") if entry.endswith("on path")]
    assert len(entries) == 1, "Каталог должен попасть в PATH ровно один раз."


def install(directory):
    if WINDOWS:
        command = [
            "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", str(REPO / ".github/scripts/install.ps1"),
            "-InstallDir", str(directory),
        ]
    else:
        command = ["sh", str(REPO / ".github/scripts/install.sh"), str(directory)]
    subprocess.run(command, cwd=REPO, check=True, timeout=600)


def backups(directory):
    return [file for file in directory.iterdir() if OLD_NAME.fullmatch(file.name)]


@contextlib.contextmanager
def running_server(binary, directory):
    directory.mkdir()
    (directory / "resocks5.main.ktav").write_text(
        "port: 0\nlisten_host: 127.0.0.1\nauth: { allow_anonymous: false }\n",
        encoding="utf-8",
    )
    (directory / "resocks5.users.ktav").write_text(
        f'users: [ {{ name: "{directory.name}", hash: init, direct: true }} ]\n',
        encoding="utf-8",
    )
    ready = threading.Event()
    state = {"started": False}
    lines = collections.deque(maxlen=32)
    process = subprocess.Popen(
        [binary.name], cwd=directory, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )

    def consume_output():
        try:
            for line in iter(lambda: process.stdout.readline(4096), ""):
                lines.append(line)
                if "Server started on " in line:
                    state["started"] = True
                    ready.set()
        finally:
            ready.set()

    reader = threading.Thread(target=consume_output, daemon=True)
    reader.start()
    try:
        if not ready.wait(30) or not state["started"] or process.poll() is not None:
            raise AssertionError("Сервер не запустился:\n" + "".join(list(lines)))
        yield process
    finally:
        # Завершаем только собственный дочерний процесс, никогда по имени.
        if process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            process.wait(timeout=10)
        reader.join(timeout=5)
        if reader.is_alive():
            raise AssertionError("Поток чтения stdout не завершился.")
        process.stdout.close()


def main():
    with tempfile.TemporaryDirectory(prefix="resocks5-installer-", dir=os.environ["RUNNER_TEMP"]) as temporary:
        root = Path(temporary)
        offline_options(root)
        directory = root / "bin with spaces"
        directory.mkdir()
        marker = directory / "keep.ktav"
        marker.write_bytes(b"keep\n")
        unrelated = directory / ".resocks5-old-user.exe"
        unrelated.write_bytes(b"not an installer backup\n")
        install(directory)
        binary = directory / ("resocks5.exe" if WINDOWS else "resocks5")
        original = binary.stat()
        assert not backups(directory), "Первая установка не должна оставлять старые копии."
        os.environ["PATH"] = str(directory) + os.pathsep + os.environ.get("PATH", "")
        config_names = ("resocks5.main.ktav", "resocks5.proxy_list.ktav", "resocks5.users.ktav")
        for name in config_names:
            (directory / name).write_bytes(b"{\n")

        # Оба процесса ищут бинарник через PATH, но читают разные конфиги из cwd.
        with (
            running_server(binary, root / "server-a") as process_a,
            running_server(binary, root / "server-b") as process_b,
        ):
            install(directory)
            assert process_a.poll() is None and process_b.poll() is None, "Обновление остановило сервер."
            assert binary.stat().st_ino != original.st_ino, "Бинарник не заменён."
            if WINDOWS:
                old = backups(directory)
                assert len(old) == 1, "Работающий старый бинарник должен сохраниться."
                assert old[0].stat().st_ino == original.st_ino, "Старый файл не переименован."
            else:
                assert not backups(directory), "Unix не требует резервных имён для активного inode."
            for state_dir in (root / "server-a", root / "server-b"):
                users = subprocess.run(
                    [binary.name, "users", "list"], cwd=state_dir, check=True,
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                )
                assert state_dir.name in users.stdout, "Команда users прочитала настройки не из cwd."
                assert all((state_dir / name).is_file() for name in config_names), "Конфиги созданы не в cwd."
            subprocess.run([binary.name, "--version"], cwd=REPO, check=True, timeout=30)
            assert process_a.poll() is None and process_b.poll() is None, "Старые серверы должны работать."

        # После завершения старого процесса следующий запуск убирает его копию.
        install(directory)
        assert not backups(directory), "Неиспользуемые старые бинарники не удалены."
        assert marker.read_bytes() == b"keep\n", "Конфиг изменён установщиком."
        assert unrelated.read_bytes() == b"not an installer backup\n", "Удалён посторонний файл."
        assert all((directory / name).read_bytes() == b"{\n" for name in config_names), "Изменены конфиги рядом с бинарником."
        subprocess.run([binary.name, "--version"], cwd=REPO, check=True, timeout=30)
    print("Установка, конфиги из cwd, обновление работающих процессов и очистка проверены.")


if __name__ == "__main__":
    main()
