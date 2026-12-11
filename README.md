# msh

Локальный менеджер SSH-серверов, учётных записей и ключей. OpenSSH обслуживает соединения. `msh connect` добавляет к интерактивной сессии управляемый обмен текстом с системным буфером.

## Установка

Из каталога [dist](dist) распакуйте архив для Windows x64 или Linux x86‑64 в свой каталог программ и добавьте его в PATH. Держите `msh-remote-linux-x86_64` рядом с `msh` или `msh.exe`. Клиент передаёт этот файл на Linux-сервер только при установке удалённого компонента.

Клиенту нужен OpenSSH с утилитами `ssh`, `ssh-keygen` и `ssh-keyscan`. Для установки и отзыва ключей на Linux используется стандартный пользовательский `~/.ssh/authorized_keys` и обычные утилиты Linux, включая `flock`. Для системного буфера Linux нужны `xclip` в X11 либо `wl-copy` и `wl-paste` в Wayland. На Windows используется системный буфер обмена.

Для `msh connect` с Linux серверный `sshd` должен разрешать обратный проброс Unix-сокета (`AllowStreamLocalForwarding remote` или `yes`). Для Win32 OpenSSH нужен обратный проброс TCP (`AllowTcpForwarding remote` или `yes`, `GatewayPorts no`). В обоих случаях проброс и терминал используют одно SSH-соединение. Стороны проверяют общий секрет сопряжения перед обменом текстом.

## Локальные серверы, аккаунты и ключи

```text
msh h add production server.example operator
msh h show production
msh u add production deploy
msh u bind production deploy production
msh u default production operator
msh k show production
msh k pub production
```

`h add` по умолчанию создаёт локальную запись для `root` на порту 22 и привязывает новый Ed25519-ключ. `--no-passphrase` явно разрешает создать ключ без парольной фразы. `--key KEY` использует существующий ключ, `--no-key` создаёт аккаунт без ключа, `--no-user` создаёт только сервер.

Явно указанный аккаунт имеет приоритет. Если его нет, `msh` использует назначенный по умолчанию либо единственный аккаунт. Если кандидатов несколько, в терминале появляется меню. В пакетном режиме нужно указать логин. Настройки обычного OpenSSH активируются командой `msh config enable`. Предпросмотр даёт `msh config preview`. После `msh config disable` собственные команды `msh` продолжают читать локальную модель.

Чтобы перенести существующий ключ, используйте `msh k import NAME PRIVATE PUBLIC`, затем привяжите его через `msh u bind HOST USER NAME`. Перед изменением парольной фразы через `msh k passphrase NAME` проверьте, что у вас есть рабочая резервная копия. Для GitHub добавьте вывод `msh k pub NAME` как публичный ключ в настройки аккаунта GitHub.

## Проверка сервера и ротация ключей

Для первого входа подтвердите ключ сервера через OpenSSH. При смене ключа сначала независимо получите его SHA256-отпечаток из доверенного источника, затем выполните:

```text
msh h trust production --fingerprint SHA256:ВАШ_ПРОВЕРЕННЫЙ_ОТПЕЧАТОК
```

Для установки ключа у выбранного аккаунта должен уже быть доступ по паролю, другому ключу или иному разрешённому способу. Для ротации последовательно выполните:

```text
msh k add next
msh k install next production operator
msh h test production operator --key next
msh u bind production operator next
msh k revoke production production operator
msh u unbind production operator production
```

Сначала подтвердите успешный вход новым ключом. `user keys` показывает содержимое `authorized_keys`. `host test --key` устанавливает новое SSH-соединение и разрешает аутентификацию только заданным приватным ключом.

## Расширенная SSH-сессия

```text
msh production operator
msh operator@production --trust
msh h remote status production operator
msh h remote update production operator
msh h remote remove production operator
```

Первый `msh connect` предлагает установку и создание пары для этой копии клиента. Компонент устанавливается в `~/.msh-remote` выбранной учётной записи. Команды `msh-copy` и `msh-paste` добавляются в PATH только внутри этой сессии.

На сервере `cat config.txt | msh-copy` переносит текст в локальный буфер. `msh-paste` доступен только при `--trust` и выводит текст локального буфера в удалённый stdout. Канал принимает текст UTF‑8 до 1 МиБ. Используйте `--trust` для учётной записи, которой готовы предоставить доступ к чтению локального буфера на время соединения. После выхода текст остаётся в системном буфере, пока его не заменит приложение или среда рабочего стола.

Для обычной SSH-сессии используйте `ssh production` после активации интеграции или SSH-адрес напрямую.

## Автодополнение

```bash
source <(msh completion bash)
```

```fish
msh completion fish | source
```

```powershell
. ([scriptblock]::Create((msh completion powershell | Out-String)))
```

## Состояние, восстановление и удаление

Состояние и пары ключей хранятся в `~/.ssh/msh`. Канонический файл — `state.toml`, фрагмент `config` генерируется из него. Для переноса или восстановления сохраните закрытую копию всего каталога. После прерванной записи следующая изменяющая операция восстанавливает производный конфиг из состояния. `MSH_SSH_DIR` указывает отдельный SSH-профиль, а `MSH_STATE_DIR` переопределяет каталог состояния.

Для удаления сначала выполните `msh h remote remove HOST USER` для установленных компонентов и `msh config disable` для локального включения. Затем уберите файлы клиента из PATH и решите, какие ключи и данные состояния следует сохранить. Публичные ключи, ранее установленные на сервер, отзываются отдельной командой `msh k revoke`.

## Сборка и проверки

```sh
docker compose --progress plain -p msh-test -f compose.test.yml build test
docker compose -p msh-test -f compose.test.yml run --rm --no-deps -T test sh /msh-test/cargo.sh check
docker compose -p msh-test -f compose.test.yml run --rm --no-deps -T test sh /msh-test/release.sh
```

Проверки запускаются без внешней сети. Архивы и файл контрольных сумм появляются в `dist/`. Журнал, результаты контейнерной проверки и статус совместной нативной приёмки ведутся в [PLAN.md](PLAN.md).

## Совместная проверка на Windows

Поднимите временный SSH-сервер только на локальном интерфейсе. Он напечатает отпечаток ключа и пароль тестового аккаунта.

```powershell
docker compose -p msh-test -f compose.test.yml --profile native up --no-deps native-ssh
```

В другом терминале запустите [сценарий приёмки](tools/test/accept-windows.ps1) с отпечатком из вывода. Он создаст отдельный профиль во временном каталоге и проверит системный OpenSSH, ключ, ACL и буфер обмена. Следуйте подсказкам при входе в тестовую оболочку.

```powershell
.\tools\test\accept-windows.ps1 -Archive .\dist\msh-windows-x86_64.tar.gz -ServerFingerprint 'SHA256:...'
```

После проверки остановите временный сервер через Ctrl+C в первом терминале.

## Совместная проверка в Linux и WSLg

Поднимите тот же временный сервер. В Linux запустите [сценарий приёмки](tools/test/accept-linux.sh) с Linux-архивом и отпечатком сервера. Выберите `x11` или `wayland` для активного рабочего стола, либо `both`, если доступны обе среды. Для WSLg подходят обе среды при установленных `xclip` и `wl-clipboard`. Временный профиль хранится в файловой системе Linux и удаляется при выходе из сценария.

```sh
sh tools/test/accept-linux.sh dist/msh-linux-x86_64.tar.gz 'SHA256:...' both
```
