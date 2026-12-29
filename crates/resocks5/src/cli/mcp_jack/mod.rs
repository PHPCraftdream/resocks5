//! `resocks5 mcp-jack …`: keys of the online management and remote control
//! of a running server over mcp-jack (not MCP).
// The doc comments below are `--help` texts, not rustdoc markup.
#![allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};

mod enable;
mod local;
mod remote;

#[cfg(test)]
mod tests;

#[derive(Debug, Args)]
pub struct McpJack {
    /// Server directory (offline commands); default is mcp_jack.dir of the
    /// main config, else ./mcp-jack.
    #[arg(long, global = true, value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Client config (online commands); default is
    /// <dir>/clients/admin/client.json.
    #[arg(long, global = true, value_name = "FILE")]
    client: Option<PathBuf>,
    #[command(subcommand)]
    action: McpJackAction,
}

#[derive(Debug, Subcommand)]
pub enum McpJackAction {
    /// Подготовить сервер: ключ сервера, реестр и ключ администратора.
    ///
    /// Офлайн, один раз. Создаёт <dir>/server.seed, <dir>/state.json и готовый
    /// набор администратора <dir>/clients/admin/ (client.json и ключ). Затем
    /// включите mcp_jack.enabled: true в resocks5.main.ktav и запустите сервер.
    Init {
        /// Адрес сервера в client.json администратора
        /// (default http://<mcp_jack.listen>/mcp-jack).
        #[arg(long)]
        url: Option<String>,
    },
    /// Ключи доступа: add / list / set-admin / revoke (офлайн).
    ///
    /// Работает при остановленном сервере. На работающем сервере используйте
    /// `resocks5 mcp-jack admin user-…` и `invite-…`.
    Creds {
        #[command(subcommand)]
        action: CredsAction,
    },
    /// Одноразовое приглашение администратора в файл (офлайн).
    ///
    /// Для удалённой машины: там `admin keygen user`, затем `admin enroll`.
    /// Ключ удалённой машины тогда не покидает её. Восстанавливает доступ,
    /// если все ключи администраторов утеряны.
    Invite {
        /// Новый файл для кода приглашения.
        #[arg(long)]
        out: PathBuf,
        /// Срок действия, 1..=604800 секунд.
        #[arg(long, default_value_t = 900)]
        ttl_seconds: u64,
    },
    /// Команды протокола mcp-jack: keygen, enroll, whoami, key-rotate,
    /// user-*, invite-* (`admin help` — список). Пути — абсолютные.
    #[command(disable_help_flag = true)]
    Admin {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Список инструментов работающего сервера с параметрами.
    Tools,
    /// Вызвать любой инструмент сервера.
    Call {
        /// Имя из `resocks5 mcp-jack tools`.
        tool: String,
        /// Аргументы JSON-объектом. Пароли так не передавайте: для них есть
        /// `account`.
        #[arg(long, conflicts_with = "args_file")]
        args: Option<String>,
        /// Аргументы из файла JSON.
        #[arg(long)]
        args_file: Option<PathBuf>,
    },
    /// Состояние сервера: версия, нагрузка, апстримы.
    Status,
    /// Перечитать конфиги и применить без разрыва туннелей.
    Reload,
    /// Перезапустить сервер (конфиг сначала проверяется).
    Restart {
        /// Оборвать открытые туннели.
        #[arg(long)]
        drop_connections: bool,
        /// Разрешить конфиг, который выключает mcp_jack.
        #[arg(long)]
        allow_lockout: bool,
    },
    /// Остановить сервер. Поднять его сможет только менеджер служб.
    Shutdown,
    /// Последние строки лог-файла (нужен file_log.enabled).
    Logs {
        #[arg(long, default_value_t = 100)]
        lines: u64,
    },
    /// Апстримы: list / add / remove / quarantine / release.
    Upstream {
        #[command(subcommand)]
        action: UpstreamAction,
    },
    /// Прокси-аккаунты на работающем сервере.
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Конфиги работающего сервера: get / set / read / write.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum CredsAction {
    /// Создать ключ и набор client.json для него.
    Add {
        /// Имя: 1–64 символа a-z, 0-9, '.', '_', '-'.
        name: String,
        /// Права администратора: всё управление сервером.
        #[arg(long)]
        admin: bool,
        /// Новый каталог набора (default <dir>/clients/<name>).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Адрес сервера в client.json.
        #[arg(long)]
        url: Option<String>,
    },
    /// Зарегистрировать ключ, который владелец создал сам (например, телефон).
    ///
    /// Передаётся только открытая часть. Печатает JSON с данными подключения
    /// для клиента; секретов в нём нет.
    Import {
        /// Имя: 1–64 символа a-z, 0-9, '.', '_', '-'.
        name: String,
        /// Открытый ключ: 32 байта, base64url без '='.
        #[arg(long, value_name = "KEY", allow_hyphen_values = true)]
        public_key: String,
        /// Права администратора: всё управление сервером.
        #[arg(long)]
        admin: bool,
        /// Адрес сервера для клиента (default http://<mcp_jack.listen>/mcp-jack).
        #[arg(long)]
        url: Option<String>,
        /// Заодно подготовить и включить управление, если оно выключено:
        /// файлы править не нужно. Порт и доступность извне берутся из --url,
        /// шифрование включается всегда. После команды перезапустите сервер.
        #[arg(long)]
        enable: bool,
    },
    /// Имена, kid и права зарегистрированных ключей.
    List,
    /// Дать или снять права администратора.
    SetAdmin {
        name: String,
        /// true или false.
        #[arg(action = clap::ArgAction::Set)]
        admin: bool,
    },
    /// Удалить ключ из реестра.
    Revoke { name: String },
}

#[derive(Debug, Subcommand)]
pub enum UpstreamAction {
    /// Апстримы всех групп и их здоровье.
    List,
    /// Добавить в список proxy_list и применить.
    Add {
        /// socks5_v4, socks5_v6, http_v4, http_v6, https_v4 или https_v6.
        list: String,
        /// [*]user:password@host:port[;secure_only]
        entry: String,
    },
    /// Удалить из списка и применить.
    Remove {
        list: String,
        host: String,
        port: u16,
        /// Только запись этого пользователя.
        #[arg(long)]
        user: Option<String>,
    },
    /// Вывести из ротации до следующей проверки.
    Quarantine { host: String, port: u16 },
    /// Вернуть из карантина.
    Release { host: String, port: u16 },
}

#[derive(Debug, Subcommand)]
pub enum AccountAction {
    /// Аккаунты без хешей.
    List,
    /// Создать аккаунт; пароль запрашивается без CLI-флага.
    Add { name: String },
    /// Создать аккаунт, пароль которого задаст первый вход.
    AddInit { name: String },
    /// Сменить пароль; запрашивается без CLI-флага.
    SetPassword { name: String },
    /// Включить/выключить, direct/pool, IP-фильтр.
    Update {
        name: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        direct: Option<bool>,
        /// Правила IP; пустая строка убирает их.
        #[arg(long)]
        allowed_clients: Option<String>,
    },
    /// Удалить аккаунт.
    Remove { name: String },
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Основной конфиг в JSON.
    Get,
    /// Изменить одну настройку, например `set network.connect_timeout_sec 5`.
    Set {
        setting: String,
        /// JSON (5, true, ["a"], null) или строка; null возвращает default.
        value: String,
        /// Только записать, не применять.
        #[arg(long)]
        no_apply: bool,
    },
    /// Показать текст конфига: main или proxy_list.
    Read { file: String },
    /// Заменить конфиг локальным файлом; сначала проверяется.
    Write {
        /// main или proxy_list.
        file: String,
        /// Новое содержимое.
        path: PathBuf,
        /// Только записать, не применять.
        #[arg(long)]
        no_apply: bool,
    },
}

pub fn run_mcp_jack(command: McpJack) -> Result<()> {
    let McpJack {
        dir,
        client,
        action,
    } = command;
    let dir = local::server_dir(dir)?;
    match action {
        McpJackAction::Init { url } => local::init(&dir, url.as_deref()),
        McpJackAction::Creds { action } => local::creds(&dir, action),
        McpJackAction::Invite { out, ttl_seconds } => local::invite(&dir, &out, ttl_seconds),
        McpJackAction::Admin { args } => remote::admin(args),
        online => {
            let client =
                client.unwrap_or_else(|| local::bundle_dir(&dir, "admin").join("client.json"));
            remote::run(&client, online)
        }
    }
}
