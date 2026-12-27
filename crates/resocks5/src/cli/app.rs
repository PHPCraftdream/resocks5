use clap::Parser;

use crate::cli::print_config_docs::DOCS;
use crate::cli::Command;

#[derive(Debug, Parser)]
#[command(
    name = "resocks5",
    about = "SOCKS5 и HTTP CONNECT: direct-прокси по аккаунту или ротация upstream.",
    long_about = "\
Прокси-сервер SOCKS5 и HTTP CONNECT на одном TCP-порту.
Именованный direct-аккаунт подключается к цели от IP этого сервера;
остальные клиенты используют SOCKS5/HTTP/HTTPS upstream, каскад gates по уровням и sand-rating.

Без аргументов запускается сервер. Настройки и аккаунты читаются из
resocks5.main.ktav, resocks5.proxy_list.ktav и resocks5.users.ktav в текущем
каталоге запуска, независимо от расположения бинарника. Нужен upstream
либо хотя бы один включённый direct-пользователь. Gate-аккаунты с более высоким
уровнем идут первыми; выходные upstream остаются последним уровнем.
Сервер сам ведёт resocks5.health.ktav: какие upstream были мертвы. После
перезапуска они сразу уходят в фоновую проверку, а не ловят клиентские запросы
(network.health_save_sec, 0 отключает).

Есть auth, каскадные IP-фильтры, banned_patterns, таймауты и лимиты,
TCP keepalive, pre-connect pool, recovery SNI/Host, TLS fragmentation и логи.
Подробности всех команд, полей, defaults, ограничений и эксплуатации — ниже.",
    version,
    after_help = "\
ПРИМЕРЫ:
  resocks5 start                     запустить в фоне из любого каталога
  resocks5 status | stop | restart   состояние, остановка, перезапуск
  resocks5                           запуск на переднем плане из текущего каталога
  resocks5 config                    полный справочник без запуска сервера
  resocks5 users add alice            создать аккаунт, запросить пароль
  resocks5 users direct alice         самостоятельный прокси без upstream
  resocks5 users pool alice           вернуть аккаунт в upstream-режим
  resocks5 users --help               все операции с аккаунтами
  resocks5 mcp-jack init             ключи онлайн-управления
  resocks5 mcp-jack status           состояние работающего сервера
  resocks5 mcp-jack --help           все команды управления (mcp-jack, не MCP)

--help показывает полный справочник, -h — краткую справку.
По умолчанию anonymous разрешён (auth.allow_anonymous=true); auth.secure_only=true разрешает только наш метод (0x80 / Resocks5-Secure).
После изменения конфигов/аккаунтов: `resocks5 restart` (или `resocks5 mcp-jack reload`). Паролей в CLI-флагах нет.",
    after_long_help = DOCS
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}
