use std::path::PathBuf;

use clap::Subcommand;

use crate::cli::mcp_jack::McpJack;
use crate::cli::UserAction;

#[derive(Debug, Subcommand)]
pub enum AutostartAction {
    /// Включить. Сервер сейчас не запускается.
    On {
        /// Каталог настроек.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Выключить. Запущенный сервер продолжает работать.
    Off {
        /// Только если запись запускает именно этот бинарник (для деинсталляции).
        #[arg(long)]
        own: bool,
    },
    /// Включён ли автозапуск. Код 3, если нет.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Запустить сервер в фоне.
    ///
    /// Работает из любого каталога. Настройки берутся из --dir, иначе из
    /// RESOCKS5_HOME, иначе из текущего каталога, если в нём уже есть конфиги,
    /// иначе из личного каталога (~/.config/resocks5, %APPDATA%\\resocks5,
    /// на macOS ~/Library/Application Support/resocks5). Вывод сервера —
    /// в resocks5.out.log там же.
    Start {
        /// Каталог настроек.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Остановить фоновый сервер.
    Stop {
        /// Каталог настроек.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Оборвать открытые туннели, не ждать их до 30 с.
        #[arg(long)]
        now: bool,
    },
    /// Перезапустить фоновый сервер (или запустить, если остановлен).
    ///
    /// Конфиг сначала проверяется: с негодным сервер не останавливается.
    /// Так же вступает в силу обновлённый бинарник.
    Restart {
        /// Каталог настроек.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Оборвать открытые туннели, не ждать их до 30 с.
        #[arg(long)]
        now: bool,
    },
    /// Работает ли сервер: pid, версия, адрес. Код 3, если остановлен.
    Status {
        /// Каталог настроек.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Запускать сервер вместе с системой: on/off/status.
    ///
    /// Права администратора не нужны. Linux — пользовательский юнит systemd,
    /// macOS — LaunchAgent, Windows — запись Run в реестре пользователя.
    /// Система выполняет `resocks5 start --dir <каталог настроек>`.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Аккаунты: add/add-init/list/set-password/remove/enable/disable/direct/pool.
    ///
    /// Работает только с resocks5.users.ktav в текущем каталоге, не запускает
    /// listener и не требует корректного main/proxy_list. Новые аккаунты
    /// включены, используют pool и не имеют дополнительного IP-фильтра.
    /// Работающий сервер применит изменения после перезапуска.
    Users {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Онлайн-управление сервером по mcp-jack: ключи и удалённые команды.
    ///
    /// mcp-jack — подписанный протокол, это не MCP: обычные MCP-клиенты с ним
    /// не работают. Начните с `resocks5 mcp-jack init`, затем включите секцию
    /// mcp_jack в resocks5.main.ktav.
    McpJack(McpJack),
    /// Полный справочник: все функции, настройки, defaults и примеры.
    ///
    /// Печатает встроенный docs/REFERENCE.md без чтения конфигов,
    /// создания файлов, запуска сервера и доступа к интернету.
    /// Тот же справочник доступен через resocks5 --help.
    Config,
}
