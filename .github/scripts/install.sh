#!/bin/sh
# Установщик resocks5 для Linux и macOS (POSIX sh). Скачивает GitHub Release,
# проверяет SHA-256 по sha256sums.txt и кладёт бинарник в каталог пользователя.
# Сервер не запускается, конфиги не трогаются.
set -eu

fail() {
    printf 'resocks5: %s\n' "$*" >&2
    exit 1
}

usage_fail() {
    printf 'resocks5: %s\n' "$*" >&2
    usage >&2
    exit 2
}

usage() {
    cat <<'EOF'
Использование: sh install.sh [параметры] [каталог установки]

  --dir DIR        Каталог установки (default ~/.local/bin).
                   Env: RESOCKS5_INSTALL_DIR
  --version X.Y.Z  Эта версия вместо последней. Env: RESOCKS5_VERSION
  --base-url URL   Откуда брать архив и sha256sums.txt: https://, file://
                   или локальный каталог. Env: RESOCKS5_BASE_URL
  --from-dir DIR   Установить распакованный архив из каталога, без загрузки
                   и без проверки SHA-256. Env: RESOCKS5_FROM_DIR
  --quiet          Только ошибки.
  --uninstall      Удалить установленные файлы. Конфиги и каталог mcp-jack
                   остаются.
  --help           Эта справка.

Коды выхода: 0 успех, 1 ошибка, 2 неверные параметры.
EOF
}

version=${RESOCKS5_VERSION:-}
install_dir=${RESOCKS5_INSTALL_DIR:-}
base_url=${RESOCKS5_BASE_URL:-}
from_dir=${RESOCKS5_FROM_DIR:-}
quiet=0
uninstall=0
positional=

while [ $# -gt 0 ]; do
    case "$1" in
        --dir|--version|--base-url|--from-dir)
            [ $# -ge 2 ] && [ -n "$2" ] || usage_fail "Параметру $1 нужно значение."
            case "$1" in
                --dir) install_dir=$2; positional=$2 ;;
                --version) version=$2 ;;
                --base-url) base_url=$2 ;;
                --from-dir) from_dir=$2 ;;
            esac
            shift 2
            ;;
        --quiet) quiet=1; shift ;;
        --uninstall) uninstall=1; shift ;;
        --help|-h) usage; exit 0 ;;
        -*) usage_fail "Неизвестный параметр: $1" ;;
        *)
            [ -z "$positional" ] || usage_fail 'Каталог установки указан дважды.'
            positional=$1
            install_dir=$1
            shift
            ;;
    esac
done

if [ -n "$from_dir" ] && { [ -n "$version" ] || [ -n "$base_url" ]; }; then
    usage_fail '--from-dir не сочетается с --version и --base-url.'
fi
version=${version#v}
case "$version" in
    *[!0-9A-Za-z.+-]*) usage_fail "Недопустимая версия: $version" ;;
esac

say() {
    [ "$quiet" -ne 0 ] || printf '%s\n' "$*"
}

[ -n "$install_dir" ] || install_dir=${HOME:?Не задан HOME}/.local/bin
case "$install_dir" in
    /*) ;;
    *) install_dir="$PWD/$install_dir" ;;
esac
share_dir="$install_dir/../share/resocks5"
licenses='LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.txt'

if [ "$uninstall" -eq 1 ]; then
    removed=0
    destination="$install_dir/resocks5"
    if [ -f "$destination" ]; then
        # Автозапуск именно этого бинарника уходит вместе с ним.
        if [ -x "$destination" ]; then
            note=$("$destination" autostart off --own 2>/dev/null) || note=
            [ -z "$note" ] || say "$note"
        fi
        rm -f -- "$destination"
        say "Удалено: $destination"
        removed=1
    fi
    if [ -d "$share_dir" ]; then
        for name in $licenses; do
            [ ! -f "$share_dir/$name" ] || { rm -f -- "$share_dir/$name"; removed=1; }
        done
        rmdir "$share_dir" 2>/dev/null || true
    fi
    [ "$removed" -eq 1 ] || say "Удалять нечего: $install_dir"
    say 'Конфиги и каталог mcp-jack не тронуты.'
    exit 0
fi

for tool in awk uname mktemp; do
    command -v "$tool" >/dev/null 2>&1 || fail "Необходима команда: $tool"
done

os=$(uname -s)
arch=$(uname -m)
case "$os:$arch" in
    # Статическая musl-сборка работает на любом Linux (glibc и musl/Alpine).
    # Релизы без неё (до 0.3.0 включительно) имели только glibc-архив x86_64.
    Linux:x86_64|Linux:amd64) target=x86_64-unknown-linux-musl; legacy_target=x86_64-unknown-linux-gnu ;;
    Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-musl ;;
    Darwin:arm64|Darwin:aarch64) target=aarch64-apple-darwin ;;
    Darwin:x86_64) target=x86_64-apple-darwin ;;
    *) fail "Готовый релиз для $os/$arch не выпускается. Windows: используйте install.ps1." ;;
esac
legacy_target=${legacy_target:-}

scratch=
staged=
cleanup() {
    [ -z "$staged" ] || rm -f -- "$staged"
    [ -z "$scratch" ] || rm -rf -- "$scratch"
}
trap cleanup 0
trap 'exit 1' 1 2 15

# Атомарная замена: временный файл на том же разделе, затем rename. Работающий
# процесс сохраняет старый inode.
put_file() {
    destination=$2
    [ ! -L "$destination" ] || fail "Нельзя заменить символическую ссылку: $destination"
    [ ! -e "$destination" ] || [ -f "$destination" ] || fail "Это не обычный файл: $destination"
    staged=$(mktemp "$(dirname -- "$destination")/.resocks5.XXXXXXXX")
    cat "$1" > "$staged"
    chmod "$3" "$staged"
    mv -f -- "$staged" "$destination"
    staged=
}

# Бинарник и лицензии из распакованного каталога.
install_from() {
    mkdir -p -- "$install_dir"
    put_file "$1/resocks5" "$install_dir/resocks5" 755
    for name in $licenses; do
        if [ -f "$1/$name" ]; then
            mkdir -p -- "$share_dir"
            put_file "$1/$name" "$share_dir/$name" 644
        fi
    done
    say "Установлено: $install_dir/resocks5"
    case ":${PATH:-}:" in
        *":$install_dir:"*) ;;
        *) say "Добавьте каталог в PATH: export PATH=\"$install_dir:\$PATH\"" ;;
    esac
    if command -v pgrep >/dev/null 2>&1 && pgrep -x resocks5 >/dev/null 2>&1; then
        say 'Работающий resocks5 остаётся на старой версии: `resocks5 restart` включит новую.'
    fi
    say 'Конфиги не изменены; сервер не запущен.'
    say 'Запуск в фоне: resocks5 start (состояние: resocks5 status).'
}

if [ -n "$from_dir" ]; then
    if [ -f "$from_dir/resocks5" ]; then
        source_dir=$from_dir
    elif [ -f "$from_dir/bin/resocks5" ]; then
        source_dir=$from_dir/bin
    else
        fail "В $from_dir нет файла resocks5."
    fi
    install_from "$source_dir"
    exit 0
fi

command -v tar >/dev/null 2>&1 || fail 'Необходима команда: tar'
if command -v sha256sum >/dev/null 2>&1; then
    hash_tool=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    hash_tool=shasum
else
    fail 'Необходима команда sha256sum или shasum (SHA-256).'
fi

# Только HTTPS; локальный источник задаётся явно через --base-url.
https_curl() {
    command -v curl >/dev/null 2>&1 || fail 'Необходима команда: curl'
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 2 \
        --connect-timeout 20 "$@"
}

fetch() {
    case "$1" in
        https://*) https_curl --max-time 300 --output "$2" "$1" ;;
        file:///*) cp -- "${1#file://}" "$2" ;;
        *://*) return 1 ;;
        *) cp -- "$1" "$2" ;;
    esac
}

repo=https://github.com/PHPCraftdream/resocks5
if [ -n "$base_url" ]; then
    case "$base_url" in
        https://*|file:///*) ;;
        *://*) usage_fail '--base-url: только https://, file:// или локальный каталог.' ;;
    esac
    base=${base_url%/}
    tag=$base
else
    if [ -n "$version" ]; then
        tag=v$version
    else
        # Фиксируем тег, чтобы архив и checksums не попали из разных релизов.
        release_url=$(https_curl --head --max-time 120 --output /dev/null \
            --write-out '%{url_effective}' "$repo/releases/latest") \
            || fail 'Не удалось определить последний релиз.'
        case "$release_url" in
            "$repo/releases/tag/"*) tag=${release_url#"$repo/releases/tag/"} ;;
            *) fail "Неожиданный адрес релиза: $release_url" ;;
        esac
        case "$tag" in
            ''|*[!a-zA-Z0-9._-]*) fail 'Недопустимый тег релиза.' ;;
        esac
    fi
    base="$repo/releases/download/$tag"
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/resocks5-install.XXXXXXXX")
# Загрузки, извлечённые данные и сам скрипт находятся отдельно.
mkdir "$scratch/archive" "$scratch/checksums" "$scratch/extracted"
fetch "$base/sha256sums.txt" "$scratch/checksums/sha256sums.txt" || fail 'Не удалось скачать SHA-256.'
asset="resocks5-$target.tar.gz"
listed() {
    awk -v name="$1" '$2 == name { found = 1 } END { exit !found }' "$scratch/checksums/sha256sums.txt"
}
if [ -n "$legacy_target" ] && ! listed "$asset"; then
    if ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then
        fail "В релизе $tag нет статической сборки, а glibc-архив на musl/Alpine не запустится."
    fi
    target=$legacy_target
    asset="resocks5-$target.tar.gz"
fi
listed "$asset" || fail "В релизе $tag нет архива $asset для $os/$arch."
say "Установка resocks5 $tag ($target)…"
fetch "$base/$asset" "$scratch/archive/$asset" || fail "Не удалось скачать $asset."

expected=$(awk -v name="$asset" '
    $2 == name { count++; hash = $1 }
    END { if (count == 1) print hash; else exit 1 }
' "$scratch/checksums/sha256sums.txt") || fail 'В sha256sums.txt нет единственной записи архива.'
[ "${#expected}" -eq 64 ] || fail 'Некорректная длина SHA-256.'
case "$expected" in *[!a-fA-F0-9]*) fail 'Некорректный SHA-256.' ;; esac
if [ "$hash_tool" = sha256sum ]; then
    actual=$(sha256sum "$scratch/archive/$asset")
else
    actual=$(shasum -a 256 "$scratch/archive/$asset")
fi
actual=${actual%% *}
[ "$actual" = "$expected" ] || fail 'SHA-256 не совпадает; установка отменена.'

# Не распаковываем пути из архива: читаем только ожидаемые файлы.
tar -tzf "$scratch/archive/$asset" > "$scratch/members.txt" || fail 'Повреждён tar.gz.'
extract() {
    member=$(awk -v name="$1" '
        $0 == "./" name || $0 == name { count++; found = $0 }
        END { if (count == 1) print found; else exit 1 }
    ' "$scratch/members.txt") || return 1
    tar -xzOf "$scratch/archive/$asset" "$member" > "$scratch/extracted/$1" \
        || fail "Не удалось извлечь $1."
}
extract resocks5 || fail 'В архиве нет единственного бинарника resocks5.'
[ -s "$scratch/extracted/resocks5" ] || fail 'Бинарник пуст.'
for name in $licenses; do
    extract "$name" || true
done

install_from "$scratch/extracted"
