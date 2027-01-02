# Первая копия файла и установка воркера

[English](../en/worker-install.md) | [Описание кандидата](release-notes.md)

Начните с локальной копии файла или установите воркер на чистом изолированном стенде. Используйте тестовые данные и учётные записи. Установщик оставляет воркер остановленным. Поддержка этой сборки в рабочей среде пока не заявлена.

## Проверка кандидата

После проверки комплекта выполните `outpost --help`. Команда выводит вводную справку на русском и английском в формате JSON. Если символы искажены, откройте вывод в кодировке UTF-8. Выполните `outpost version` и перед запуском воркера сравните `result.revision` с коммитом из проверенного манифеста.

Нужны Linux amd64 или arm64, Python 3.11+ и GNU `sha256sum`. На всех этапах используйте одни и те же ненулевые UID и GID.

Начните в корне **проверенной распаковки**. Сверьте репозиторий, идентификатор запуска и номер попытки в `candidate.json` с независимо выбранной сборкой. Задайте `CANDIDATE_SHA256` по отдельно сохранённой сумме SHA-256 этого файла, `REVISION` по полному хешу выбранного коммита, а `ARCH` по архитектуре хоста (`amd64` или `arm64`). При любом расхождении остановитесь.

```sh
set -eu
printf '%s  candidate.json\n' "$CANDIDATE_SHA256" | sha256sum --strict --check -
sha256sum --strict --check SHA256SUMS
python3 -I - "$REVISION" "$ARCH" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(".")
c = json.loads((root / "candidate.json").read_bytes())
d = json.loads((root / "distribution/manifest.json").read_bytes())
if not (c["commit"] == d["revision"] == sys.argv[1]
        and "install/bootstrap-worker.py" in c["files"]
        and c["nativeArchitecture"] == sys.argv[2] in d["architectures"]):
    sys.exit(1)
for name, record in c["files"].items():
    with (root / name).open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            sys.exit(1)
PY
```

## Первая копия файла

Запустите `outpost-kit` из проверенного архива под обычным пользователем Linux. Понадобятся Python 3.11+, оболочка с UTF-8, `mktemp` и `cmp`. Docker, сертификаты и сеть для этого примера не нужны. Сохраните значение `ARCH` из шага проверки. Задайте в `OUTPOST_TRIAL_PARENT` абсолютный путь к существующему закрытому тестовому каталогу вне распаковки, без символических ссылок. Выполните блок целиком из корня распаковки. Он создаст новый каталог и выведет его путь.

Сначала сохраним тестовый файл, затем изменим содержимое и создадим вторую версию. Укажите тот же идентификатор `file` вместе с `--previous`, чтобы Outpost мог повторно использовать неизменённые блоки. Для каждой версии создадим отдельный комплект и восстановим файл с ключом для чтения. Две последние проверки сравнят файлы с исходным и изменённым текстом.

<!-- first-file-example -->

```sh
(
set -eu
umask 077
case "${ARCH:?}" in amd64|arm64) ;; *) exit 2 ;; esac
case "${OUTPOST_TRIAL_PARENT:?}" in /*) ;; *) exit 2 ;; esac
kit="$(pwd -P)/distribution/linux_$ARCH/outpost-kit"
test -x "$kit"
work=$(mktemp -d -- "$OUTPOST_TRIAL_PARENT/outpost.XXXXXXXX")
cd -P "$work"
printf 'Directory: %s\n' "$PWD"
writer="$PWD/owner.json"
reader="$PWD/recovery.json"
store="$PWD/store"
name='Пример 1.txt'
"$kit" keygen --owner "$writer" > domain.json
"$kit" recovery-key --owner "$writer" --dest "$reader" > recovery-result.json

field() {
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["result"][sys.argv[1]])' "$1" < "$2"
}
printf 'first\n' > original.txt
cp original.txt source.txt
"$kit" backup --owner "$writer" --store "$store" --source "$PWD/source.txt" --name "$name" > v1.json
file=$(field file v1.json)
v1=$(field version v1.json)
printf 'second\n' > source.txt
"$kit" backup --owner "$writer" --store "$store" --source "$PWD/source.txt" --name "$name" \
  --file "$file" --previous "$v1" > v2.json
v2=$(field version v2.json)
test "$file" = "$(field file v2.json)"
test "$v1" != "$v2"

for n in 1 2; do
  version=$(field version "v$n.json")
  "$kit" export --owner "$writer" --store "$store" --version "$version" --dest "$PWD/kit$n" > "export$n.json"
  "$kit" restore --owner "$reader" --store "$PWD/kit$n" --version "$version" --dest "$PWD/restored$n" > "restore$n.json"
done
cmp original.txt "restored1/$name"
cmp source.txt "restored2/$name"
printf 'OUTPOST_FIRST_FILE_OK versions=2 restored=2\n'
)
```

<!-- /first-file-example -->

В конце появится `OUTPOST_FIRST_FILE_OK versions=2 restored=2`. Откройте файлы в `restored1` и `restored2` и сравните текст. Идентификаторы версий из `v1.json` и `v2.json` указывают, какие данные ожидать при восстановлении. В примере используется один локальный диск. Он не проверяет связь с другой нодой и не защищает от потери диска.

Для независимого восстановления сохраните комплект выбранной версии, её идентификатор из доверенной квитанции, проверенную программу чтения и отдельно защищённую копию `recovery.json`. Оба ключа позволяют читать данные. Файл `owner.json` оставьте у создателя копии. Не передавайте ключи воркеру хранения. При ошибке остановитесь на проблемном шаге и оставьте каталог закрытым. Повторный запуск в новом каталоге сохранит прежние результаты. После проверки можно удалить только каталог этого примера.

Передайте `outpost-kit restore` один параметр `--version` с идентификатором из доверенной квитанции. При пустом значении или повторе параметра команда завершится до открытия ключа и хранилища. Каталог восстановления не появится. Для двух версий выполните две команды с разными каталогами назначения.

## Файлы закрытых панелей

На одном доверенном узле Linux можно раздельно запустить сервис управления, веб-интерфейс и источник. Подключайте учётные данные сервиса, клиентский сертификат веб-интерфейса и допуск источника из разных каталогов. Для сервиса управления используйте проверенный образ воркера с командой `management-run`. Страницы интерфейса встроены в этот исполняемый файл. Веб-посредник использует свой клиентский сертификат и локальный сокет. Только источнику нужна выбранная папка с данными. Ключи подписи храните вне всех трёх ролей.

Сначала выполните [проверку загруженной сборки](distribution.md) с `--verify-only`. Используйте доверенную рабочую копию выбранного коммита. В её каталоге `scripts/` находятся инструмент подготовки и три его зависимости `verify-candidate-release.py`, `verify-release.py` и `build-release.py`. Храните эти инструменты отдельно от архива. Скрипты панелей входят в сборку v3. Для более ранней версии сохраните текущую установку или выберите проверенную v3. Не добавляйте отдельные скрипты в старую распаковку.

Следующая проверка запускает выбранный код. Используйте изолированную среду Linux нужной архитектуры с закреплённой версией Python 3.11 или новее, стандартной библиотекой с модулями `ssl` и `ctypes`, TLS и libc с `renameat2`. Отключите сеть, не подключайте учётные данные и копии. Выберите новый каталог внутри своего закрытого `work`. Возьмите `CANDIDATE_SHA256` из поля `manifestSHA256` независимой записи выбора. Для `REPOSITORY`, `REVISION`, `RUN_ID`, `ATTEMPT` и `ARCH` используйте её поля `repository`, `commit`, `runId`, `runAttempt` и `nativeArchitecture`.

```sh
python3 -I -B scripts/prepare-candidate-roles.py \
  --root "$work/selected" --output "$work/roles" \
  --sha256 "$CANDIDATE_SHA256" --repository "$REPOSITORY" --commit "$REVISION" \
  --run-id "$RUN_ID" --run-attempt "$ATTEMPT" --native-architecture "$ARCH" \
  --probe
```

Проверьте наличие `roles.json`, `probePassed=true` и `started=false`. Сверьте SHA-256 файла со значением `receiptSHA256` в выводе. Без `--probe` команда только подготавливает файлы. Проверка охватывает три точки запуска, отложенные импорты, параметры расписания, команды и версию CLI, оба параметра сбора отчётов и перечень файлов интерфейса в веб-посреднике. Обновляйте его вместе со встроенным интерфейсом. Регистрация узла и доступность сети проверяются отдельно.

Чтобы отдельно проверить загруженную сборку v3 на её архитектуре, задайте в `$WORK` новый абсолютный путь на закрытом томе. Используйте изолированный хост без учётных данных сервисов. Команда повторно проверяет ZIP, распаковывает вторую копию и **выполняет** выбранные модули и CLI в режиме проверки. Для проверки без запуска загруженного кода используйте `--verify-only`.

```sh
python3 -I -B scripts/check-downloaded-install.py --probe-roles \
  --selection "$SELECTION" --metadata "$METADATA" \
  --artifact "$ZIP" --work "$WORK"
```

Передайте те же независимую квитанцию выбора и метаданные в JSON и тот же загруженный ZIP. Проверьте `DOWNLOADED_ROLES_PASS`, идентификатор выбранного архива и SHA-256 файла `$WORK/private/roles.json`. В CI на каждой архитектуре эта квитанция также сравнивается с полученной до загрузки архива. Проверка не запускает службы и не подтверждает загрузку хоста или подключение к приёмнику.

- В `source` находятся CLI и шесть модулей источника. Для `source_console.py` укажите путь к этому `outpost` в `--op`. При обновлении зарегистрированного источника сохраняйте абсолютный путь `--op` внутри контейнера даже при смене каталога на хосте.
- В `web` находятся `management_socket.py` и помощник первичной настройки. После настройки уберите входной каталог.
- `report-setup` предназначен для отдельного временного сеанса владельца. Не подключайте его к постоянным сервисам.

Для каждой роли подключайте только её каталог в режиме чтения от имени пользователя, который подготовил сборку. Состояние храните отдельно. После прерывания выберите новый путь. Не запускайте неполный комплект. Перед обновлением сохраните предыдущие проверенные файлы, настройки и пригодную для восстановления копию состояния. Перед переключением сверьте совместимость чтения и редакцию зарегистрированного источника. Возврат к прежней версии возможен только с совместимым состоянием.

## Подготовка образа и каталогов воркера

Для локальной копии файла остальные шаги не нужны. Для воркера перейдите в корень проверенной распаковки `outpost-ci-candidate-3` или `outpost-ci-candidate-2`. Нужен локальный Docker Engine с Unix-сокетом. Среда должна обеспечивать изоляцию cgroup, лимиты в один CPU, 768 МиБ памяти без подкачки и 128 процессов, корневую файловую систему только для чтения и временную файловую систему на 64 МиБ.

### Проверка диска данных

Разблокируйте диск и смонтируйте нужную файловую систему ext4, XFS или Btrfs. Независимо проверьте физический диск и точку монтирования. Задайте в `KNOWN_DATA_ROOT` путь к существующему каталогу на проверенном томе и один раз получите идентификатор файловой системы.

```sh
python3 -I -c 'import os,sys; print(format(os.statvfs(sys.argv[1]).f_fsid,"016x"))' "$KNOWN_DATA_ROOT"
```

Сохраните эти 16 шестнадцатеричных цифр в нижнем регистре отдельно. Задайте `DATA_FSID` по сохранённой записи. Если диск недоступен, остановитесь. Не подставляйте идентификатор файловой системы, которая теперь видна по тому же пути.

Выберите два **новых абсолютных пути** вне распаковки. Задайте `OUTPOST_DATA` на проверенном диске и `OUTPOST_PRIVATE` для закрытых файлов ноды. Оба каталога должны отсутствовать, один путь не должен быть вложен в другой. Родительские каталоги должны уже существовать, принадлежать оператору и иметь права `0700`. Исключите символические ссылки в обоих путях.

### Проверка и подтверждение подготовки

```sh
python3 -I install/bootstrap-worker.py --prepare-candidate "$CANDIDATE_SHA256" \
  --revision "$REVISION" --data "$OUTPOST_DATA" --private "$OUTPOST_PRIVATE" \
  --data-fsid "$DATA_FSID"
```

Предварительная проверка не собирает образ и не создаёт каталоги. В ответе должны быть `format=outpost-worker-prepare-1`, `prepared=false`, `initialized=false`, `started=false` и `image=null`. Сверьте сборку, коммит, пути и ожидаемую точку монтирования. Только после этого скопируйте выведенное значение `planSHA256` в `REVIEWED_PREPARATION_SHA256` и повторите команду с теми же входными данными.

```sh
python3 -I install/bootstrap-worker.py --prepare-candidate "$CANDIDATE_SHA256" \
  --revision "$REVISION" --data "$OUTPOST_DATA" --private "$OUTPOST_PRIVATE" \
  --data-fsid "$DATA_FSID" --approve "$REVIEWED_PREPARATION_SHA256"
```

Скрипт повторно проверяет план и собирает образ локально только из проверенных файлов. Сборка начинается с `FROM scratch`, без скачивания образов, назначения тега и сетевых команд. Скрипт создаёт только два указанных пустых каталога с правами `0700`. Проверьте `prepared=true`, `initialized=false` и `started=false`. Присвойте `OUTPOST_IMAGE` полное значение поля `image` вместе с префиксом `sha256:`. Перейдите к [подготовке данных владельца](#подготовка-данных-владельца). Для регистрации тома нужно отдельное подтверждение.

### Ручной вариант

Выберите этот путь **вместо** двух команд подготовки. Сверьте диск и точку монтирования с сохранённым идентификатором. От имени оператора создайте оба пустых каталога с правами `0700`. Соберите образ из той же проверенной распаковки и сохраните выведенный идентификатор образа.

```sh
set -eu
image=$(docker build --quiet --network=none --pull=false --platform "linux/$ARCH" \
  --build-arg "TARGETARCH=$ARCH" --build-arg "REVISION=$REVISION" distribution)
OUTPOST_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
printf '%s\n' "$OUTPOST_IMAGE"
```

## Первые ключи подписи и политика приёмника

Пример рассчитан на новый изолированный стенд с одним доверенным источником, одним доверенным приёмником и маленьким синтетическим файлом. Для существующей установки используйте её утверждённые ключи, эпоху и политику. Если для данных нужны дополнительные копии, снимок или другое место хранения, остановитесь. Пример разрешает только прямую передачу `push`, без облака и посредников.

### Создание двух пар ключей

На автономной машине владельца откройте отдельную оболочку в корне проверенного комплекта. Задайте `ARCH`, как описано выше. Используйте абсолютные пути без символьных ссылок. Подготовьте отдельные приватные каталоги `OWNER_ROOT` и `PLANNER_ROOT` с режимом `0700` от имени текущего пользователя и пустой каталог `OWNER_VOLUME` на выбранном смонтированном диске. Планировщику нужен собственный ключ даже без облачной цели. В рабочей установке каждая роль создаёт свою пару в своём защищённом окружении.

```sh
set -eu
umask 077
op="$PWD/distribution/linux_$ARCH/outpost"
kit="$PWD/distribution/linux_$ARCH/outpost-kit"
"$op" signing-keygen --role owner --output "$OWNER_ROOT/owner"
"$op" signing-keygen --role planner --output "$PLANNER_ROOT/planner"
"$op" volume-probe --store "$OWNER_VOLUME" --output "$OWNER_ROOT/probe.json"
```

Для `OWNER_SCOPE` возьмите `result.publicKeySHA256` из ответа для роли **owner**. Это SHA-256 исходных 32 байт открытого ключа. Отдельно сохраните роль и отпечаток каждой пары. Файлы `private.json` и `public.json` имеют режим `0600`. Роль указывается при создании пары и в ответе команды. В самих файлах метки роли нет. Для каждой роли нужна отдельная пара. В `PLANNER_PUBLIC` укажите путь к проверенному `public.json` планировщика. Закрытые ключи обеих ролей храните вне источников, воркеров и общих хранилищ.

Перед регистрацией сверьте наблюдение с ожидаемой файловой системой, точкой монтирования и каталогом. Используйте только новые пути. После ошибки проверьте, остались ли закрытый промежуточный каталог или готовая пара. До выяснения результата не повторяйте создание.

```sh
"$op" volume-enroll --store "$OWNER_VOLUME" --input "$OWNER_ROOT/probe.json" \
  --node "$OWNER_SCOPE" --epoch 1 --output "$OWNER_ROOT/volume.json"
mkdir -m 700 -- "$OWNER_VOLUME/epochs"
epoch="$OWNER_VOLUME/epochs/initial"
python3 -I - "$OWNER_ROOT" "$OWNER_VOLUME/epochs" <<'PY'
import json, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
request = dict(format="outpost-owner-epoch-request-1", reason="initial",
               operationId=secrets.token_hex(32), directory=sys.argv[2],
               volume=json.loads((root / "volume.json").read_bytes()))
with (root / "epoch-request.json").open("x") as f:
    json.dump(request, f)
PY
"$op" owner-epoch-create --input "$OWNER_ROOT/epoch-request.json" \
  --key "$OWNER_ROOT/owner/private.json" --output "$epoch"
"$op" owner-epoch-inspect --input "$epoch/preparation.json" --trust "$OWNER_ROOT/owner/public.json"
"$kit" recovery-key --owner "$epoch/data-owner.json" --dest "$OWNER_ROOT/recovery.json"
```

Сверьте состояние `PREPARED`, операцию из `epoch-request.json`, совпадение `actor` с `OWNER_SCOPE`, `reason=initial` и эпоху 1. Для независимого восстановления отдельно сохраните и защитите `recovery.json` и `trust.json`. Ключ восстановления позволяет расшифровать данные. Оставьте `maintenance-key.json` на автономной машине. Не передавайте никому весь каталог эпохи.

### Проверка квитанции выдачи

Оставьте каталог вывода на узле подписи. Его владельцем должен быть оператор, только ему нужна запись. Рекомендуемый режим `0700`. Используйте локальную файловую систему с надёжным сбросом на диск и поддержкой `RENAME_NOREPLACE`. При подписи рядом с выходным файлом создаётся закрытый каталог `.outpost-issuance`. Храните журнал отдельно от документов, которые передаёте на узлы. Не отправляйте весь родительский каталог. Зарезервируйте место под небольшую квитанцию для каждой операции и временное хранение одного полного документа при подписи.

После подписи выберите квитанцию по полю `digest` (SHA-256 точных байтов выходного файла), команде и независимо проверенному подписанту. Для допуска на приём из следующего раздела выполните команду проверки.

```sh
"$op" issuance-verify --key "$OWNER_ROOT/owner/public.json" \
  --input "$OWNER_ROOT/authority.json" \
  --receipt "$OWNER_ROOT/.outpost-issuance/$OPERATION.json"
```

Укажите в `OPERATION` 64 строчных шестнадцатеричных символа из имени подходящего файла. Файл открытого ключа содержит только `publicKey`. Ограничьте доступ ко всем трём файлам. Проверенная квитанция `outpost-issuance-1` содержит отпечаток ключа подписанта (`actor`), команду, код назначения (`reason`), непрозрачный идентификатор операции, контрольную сумму, время допуска и подтверждения результата в секундах Unix. Пути, сам допуск и закрытые ключи в неё не входят. Команда локально сверяет документ и подпись. Она не устанавливает актуальность прав, факт установки, согласие получателя или полноту истории при утрате журнала.

- `ADMITTED` фиксирует допуск до публикации. При прерывании или `AUDIT_UNCONFIRMED` результат остаётся неизвестным. Сохраните исходный запрос, ключ, путь вывода, журнал и файл `.outpost-pending-`, если он остался. Повторите исходную команду на закрытом томе только при действующем разрешении на выдачу того же документа. Если выходной файл отсутствует, команда может его создать.
- `ISSUED` подтверждает создание файла. `RECONCILED` означает, что после прерывания найден и проверен ранее записанный документ. Сохраняется исходное время допуска. Время подтверждения относится к последующей сверке.
- При расхождении документа, открытом доступе к временному файлу или конфликте результата выдача не подтверждается. Остановитесь и проверьте закрытые входные данные и хранилище. Не удаляйте запись с неизвестным результатом ради повтора. Завершённая операция остаётся использованной даже после переноса файла. Для отдельно разрешённой замены выберите новый путь и сохраните старую квитанцию.

Если исходный закрытый файл уже находится по указанному при выдаче пути, оператор может подтвердить его, даже когда срок действия истёк. Новый допуск не создаётся.

```sh
"$op" issuance-reconcile --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/authority.json" \
  --receipt "$OWNER_ROOT/.outpost-issuance/$OPERATION.json"
```

Используйте прежний ключ подписи, исходный абсолютный путь без лишних компонентов и связанную квитанцию из того же журнала. Команда откажет при отсутствии результата, ссылке на файл, изменённых байтах, чужой квитанции или незавершённой подготовке с фиксированным именем. Совпадающую итоговую квитанцию она вернёт без изменений. Сверка не продлевает полномочия. Если первая запись прервалась, может остаться отдельный файл `.outpost-write-`. Сохраните его в закрытом каталоге для разбора. При разрешённом повторе подписи исполнитель использует новое временное имя и не изменяет оставшийся файл.

Журнал охватывает автономную подпись политик, полномочий на команды, регистрации отчётов, допуска источника, наблюдений, делегирования загрузки, обслуживания, защиты срока хранения, завершения прерванной загрузки, ограничения прав источника на запись, согласования исхода, вывода незапущенного источника и восстановления квитанции. Старые документы продолжают читаться. Исторические подтверждения задним числом не создаются. Перед откатом сохраните журнал и завершите сверку текущей версией CLI.

### Разрешение прямой передачи

Вычислите разные `SOURCE_ID` и `NODE_ID` источника и приёмника как SHA-256 от представления DER SubjectPublicKeyInfo их конечных сертификатов. Запишите их строчными шестнадцатеричными цифрами. Задайте согласованные идентификаторы арендатора и профиля `TENANT_ID` и `PROFILE_ID` по 64 таких цифры. Сохраните домен и репозиторий из `trust.json`. Задайте согласованные начало и конец допуска `START_UNIX` и `END_UNIX` в секундах Unix с запасом на проверку. В `ENDPOINT` укажите доступный с источника адрес HTTPS приёмника без пути и завершающей косой черты. Сверьте его с сертификатом. Маршрут согласуйте отдельно.

```sh
python3 -I - "$OWNER_ROOT" "$epoch" "$SOURCE_ID" "$NODE_ID" "$TENANT_ID" \
  "$PROFILE_ID" "$START_UNIX" "$END_UNIX" <<'PY'
import json, pathlib, sys
root, epoch = map(pathlib.Path, sys.argv[1:3])
source, node, tenant, profile, start, end = sys.argv[3:]
grant = dict(format="outpost-ingress-authority-1", revision=1, tenant=tenant,
             source=source, ingress=node, profile=profile, notBefore=int(start),
             expiresUnix=int(end), trust=json.loads((epoch / "trust.json").read_bytes()),
             maxBytes=67108864, maxObjects=128)
with (root / "grant-request.json").open("x") as f:
    json.dump(grant, f)
PY
```

Проверьте `grant-request.json` перед подписью. Лимиты допуска в этом примере составляют 64 МиБ и 128 объектов. Приёмнику задан бюджет 128 МиБ. Для реальной нагрузки определите лимиты отдельно.

```sh
"$op" source-authority-sign --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/grant-request.json" --output "$OWNER_ROOT/authority.json"
python3 -I - "$OWNER_ROOT" "$PLANNER_PUBLIC" "$ENDPOINT" <<'PY'
import json, pathlib, sys
root, public = map(pathlib.Path, sys.argv[1:3])
raw = (root / "authority.json").read_bytes()
grant = json.loads(raw)
source, node, trust = grant["source"], grant["ingress"], grant["trust"]
placement = dict(domain=trust["domain"], allowedClasses=["trusted"], holders=[node],
                 transit=[source], edges=[{"from": source, "to": node, "mode": "push"}])
policy = dict(format="outpost-control-1", node=node, revision=1, ingress=[grant],
              notBefore=grant["notBefore"], expiresUnix=grant["expiresUnix"],
              nodes=[{"id": source, "class": "trusted"},
                     {"id": node, "class": "trusted", "endpoint": sys.argv[3]}],
              domains=[dict(trust=trust, planner=json.loads(public.read_bytes())["publicKey"],
                            placement=placement)],
              limits=dict(parallel=1, attemptMillis=30000, pollSeconds=30,
                          capacityBytes=134217728, reserveBytes=26843546,
                          spoolBytes=16777216, telemetryBytes=1048576))
body = json.dumps(policy, separators=(",", ":")).encode()
if raw not in body:
    raise SystemExit("signed authority changed")
with (root / "policy-request.json").open("xb") as f:
    f.write(body)
PY
```

Перед подписью проверьте в `policy-request.json` идентификаторы нод, домен, ключи доверия, сроки, адрес HTTPS, открытый ключ планировщика, лимиты и единственное ребро `push`. Встроенный допуск должен побайтово совпадать с подписанным документом.

```sh
"$op" config-sign --key "$OWNER_ROOT/owner/private.json" \
  --input "$OWNER_ROOT/policy-request.json" --output "$OWNER_ROOT/policy.json"
```

Передайте приёмнику только его подписанный `policy.json`, открытый ключ владельца для шаблона и собственные материалы TLS. Источник подготовьте отдельно по инструкции ниже. Все приватные файлы храните вне распакованного комплекта.

## Подготовка данных владельца

Ещё раз проверьте, что смонтирован ожидаемый диск и оба каталога пусты. Оставьте `OUTPOST_DATA` пустым до регистрации. Поместите файлы владельца только в `OUTPOST_PRIVATE`.

В закрытом каталоге нужны ровно пять непустых обычных файлов без ссылок с правами `0600`. Их предоставляет владелец стенда. Файлы должны принадлежать оператору.

- В `ca.crt`, `node.crt` и `node.key` поместите доверенный сертификат УЦ, действующую цепочку клиентского сертификата Ed25519 и соответствующий закрытый ключ в PEM. Независимо сверьте `NODE_ID` с владельцем. Это SHA-256 от DER-представления SubjectPublicKeyInfo конечного сертификата в виде строчных шестнадцатеричных цифр.
- В `policy.json` нужна действующая конфигурация этого узла с подписью владельца. Закрытые ключи полномочных сторон и материалы восстановления храните отдельно.
- Для `bootstrap-template.json` подставьте в шаблон идентификатор узла и 32-байтовый открытый ключ владельца в base64. Оставьте привязку тома и данные доступа к внешним хранилищам пустыми.

```json
{
  "format": "outpost-bootstrap-2",
  "volume": {},
  "directory": "/var/lib/outpost/worker",
  "node": "NODE_ID",
  "ownerPublicKey": "OWNER_PUBLIC_KEY_BASE64",
  "certificateFile": "/run/outpost/node.crt",
  "privateKeyFile": "/run/outpost/node.key",
  "caFile": "/run/outpost/ca.crt",
  "credentialFiles": {}
}
```

### Выбор роли до предварительной проверки

По шаблону выше воркер не слушает входящие HTTPS-подключения. Оставьте его таким для исходящих запросов. Для прямого приёма от источника в том же сетевом пространстве имён добавьте в шаблон поле `"listen": "127.0.0.1:9443"` **до** предварительной проверки. В отдельном контейнере адрес обратной связи ведёт в сам контейнер. Для другой топологии выберите локальный адрес, доступный воркеру в разрешённой сети. Сертификат должен допускать клиентскую и серверную аутентификацию. В SAN должно быть имя или IP из HTTPS-адреса приёмника на источнике.

В подписанной политике укажите приёмник среди разрешённых держателей, разрешите прямой маршрут `push` от источника и включите в `ingress` соответствующее разрешение с подписью владельца. Одно поле `listen` права доступа не даёт. После изменения шаблона повторите предварительную проверку. Не инициализируйте повторно уже зарегистрированный том.

## Предварительная проверка и подтверждение

Для регистрации тома используйте `OUTPOST_IMAGE` из выбранного способа подготовки. Установщик проверяет изоляцию до подключения закрытых файлов. Одноразовые контейнеры выполняются с отключённой сетью.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" --data-fsid "$DATA_FSID"
```

В ответе должны быть `outpost-worker-install-1`, `initialized=false` и `started=false`. Сверьте образ, версию, архитектуру, UID/GID, узел, ревизию конфигурации и идентификаторы обоих каталогов с выбранными путями и точками монтирования. Только после одобрения присвойте `REVIEWED_PLAN_SHA256` значение `planSHA256` **из этого ответа**. Продолжайте в той же оболочке с теми же входными данными. Не используйте для регистрации хеш плана подготовки.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" --data-fsid "$DATA_FSID" \
  --approve "$REVIEWED_PLAN_SHA256"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -d "$OUTPOST_DATA/worker"
test -s "$OUTPOST_PRIVATE/worker.json"
```

Проверьте совпадение плана и идентификаторов, а также `initialized=true` и `started=false`. У worker появилась привязка тома с эпохой 1, политика сохранена локально. При отдельном разрешённом запуске подключите закрытый каталог только для чтения и подтвердите `ACTIVE` для нужного узла и ревизии конфигурации. Регистрация узла в центре в эту процедуру не входит.

### Изменение политики на работающем держателе

Отдельный процесс `config-apply` может завершиться, пока в памяти воркера ещё действует предыдущая политика. Перед допуском нового запроса другой ноды, операции приёма данных, запроса перечня поколений, наблюдения или сбора отчёта держатель сверяет ревизию и подпись с локальным кэшем политики. Для записи политики и сверки используется одна блокировка. Связь с центром для этого не нужна.

Воркер снимает блокировку до сетевого обмена и работы с объектами по запросу. Новая политика прекращает допуск по прежней даже при отложенном начале действия. Пока воркер обновляется, клиент может получить HTTP 503. После обновления обрабатываются только разрешённые новой политикой запросы. Для запросов, допущенных до изменения, сохраняются отмена и ограничение по времени. Смена политики не позволяет отозвать уже отправленные данные или подтвердить получение политики отключённой нодой.

В проверках наблюдений на занятом диске отдельная подписанная политика ограничивает попытку 60 секундами. На начальную репликацию тест отводит 180 секунд, на остановку - 30. Обычный профиль сохраняет границы 5, 12 и 8 секунд соответственно. В обоих профилях одинаково проверяются подписи и отказ при перегрузке. Когда заблокированные запросы занимают слоты, новая политика в обоих случаях должна вступить в силу за 3 секунды.

### Реестр приёмника занят

При проверке готовности к новому захвату воркер проверяет резерв для `ingress/state/registry.json`. В этот же файл он записывает решение о приёме. Если резерв удерживает другая операция записи, приёмник отвечает `503` с заголовком `Retry-After: 1`. После задержки повторите тот же подписанный запрос. При отказе состояние реестра сохраняется, слот остаётся свободным. Резерв другого файла учитывается в общем расходе места и не блокирует реестр.

Проверка готовности отражает состояние на момент запроса. До записи резерв может занять другой запрос. При нехватке места (`507`) требуется заново оценить доступную ёмкость.

## Запуск и проверка одного воркера

Если включён сбор замеров, воркер в фоне сохраняет последний замер приёма
от источника или передачи между узлами. На локальную запись отведено пять
секунд. При смене активной политики запись отменяется. Если очередь полна
или сохранить результат не удалось, возможны пропуски в измерениях.
Передача данных не ждёт записи замера. Для подтверждения резервной копии
проверяйте подписанную квитанцию поколения.

Продолжайте **только с отдельного разрешения** на запуск воркера и создание его частной сети Docker. Откройте новую оболочку в корне проверенной распаковки с теми же UID/GID, что при регистрации. Нужен Docker Compose v2 с поддержкой `COMPOSE_DISABLE_ENV_FILE`. Задайте проверенные значения `OUTPOST_IMAGE`, `OUTPOST_DATA`, `OUTPOST_PRIVATE`, `DATA_FSID`, `REVISION` и `NODE_ID`. Сверьте оба каталога и точку монтирования с квитанцией регистрации. Укажите ниже тот же доверенный локальный сокет Docker, что при регистрации. Остановитесь при любом расхождении или если том уже занят другим воркером.

Новый проект не публикует порты. Адрес обратной связи доступен только в том же сетевом пространстве имён. Для связи с другой нодой по HTTPS нужны разрешённый маршрут, подходящий сертификат и подписанная политика. Другие ноды автоматически к этой сети не подключаются.

```sh
set -eu
socket=unix:///var/run/docker.sock
project=outpost-$(python3 -I -c 'import uuid; print(uuid.uuid4().hex)')
outpost_docker() {
  env -i PATH="$PATH" HOME="$HOME" COMPOSE_DISABLE_ENV_FILE=1 \
    OUTPOST_UID="$(id -u)" OUTPOST_GID="$(id -g)" OUTPOST_IMAGE="$OUTPOST_IMAGE" \
    OUTPOST_DATA="$OUTPOST_DATA" OUTPOST_PRIVATE="$OUTPOST_PRIVATE" \
    docker --host "$socket" "$@"
}
outpost_compose() {
  outpost_docker compose -p "$project" -f "$PWD/distribution/compose.yaml" "$@"
}
readonly socket project
label="label=com.docker.compose.project=$project"
existing=$(outpost_docker container ls -aq --filter "$label")
networks=$(outpost_docker network ls -q --filter "$label")
test -z "$existing$networks"
observed=$(python3 -I -c 'import os,sys; print(format(os.statvfs(sys.argv[1]).f_fsid,"016x"))' "$OUTPOST_DATA")
test "$observed" = "$DATA_FSID"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -s "$OUTPOST_PRIVATE/worker.json"
outpost_compose create --no-build --no-recreate --pull never worker
worker_id=$(outpost_compose ps --all --quiet --no-trunc worker)
readonly worker_id
info='{{.Image}} {{.State.Status}} {{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}}'
test "$(outpost_docker container inspect -f "$info" "$worker_id")" = "$OUTPOST_IMAGE created $project worker"
printf '%s %s\n' "$project" "$worker_id"
trap 'outpost_docker stop --time 30 "$worker_id"' EXIT
outpost_docker start "$worker_id"
outpost_status() {
  outpost_docker exec "$worker_id" /outpost worker-status --require-isolation --bootstrap /run/outpost/worker.json
}
outpost_status
```

Оставьте оболочку открытой. В течение 45 секунд повторяйте только `outpost_status`. Сверьте `revision` с `REVISION`, `result.node` с `NODE_ID`, а `result.configurationRevision` с одобренной ревизией политики. Дождитесь `result.phase=ACTIVE`. При расхождении, ошибке или истечении срока сразу перейдите к остановке.

### Обновление политики при необходимости

Если владелец предоставил новую подписанную политику, поместите её на хосте в `$OUTPOST_PRIVATE/policy-next.json` с тем же владельцем и правами `0600`. Оставьте каталог в контейнере доступным только для чтения.

```sh
outpost_docker exec "$worker_id" /outpost config-apply --require-isolation \
  --bootstrap /run/outpost/worker.json --input /run/outpost/policy-next.json
outpost_status
```

Дождитесь `result.configurationAccepted=true`, затем повторите проверку статуса для новой ревизии. Для автоматического получения политики по разрешённому маршруту HTTPS можно вместо этого указать в шаблоне до регистрации оба поля `controlEndpoint` и `controlIdentity`.

После PUSH, PULL или приёма от источника проверьте [локальный журнал публикаций](peer-transfer.md#локальный-журнал-публикаций) по ревизии индекса. Храните файл допуска и историю квитанций вместе с репликой. До отката дайте этому воркеру завершить сверку прерванной публикации.

Перед [добавлением варианта восстановления](trusted-recovery.md#добавление-вариантов-восстановления) завершите текущую работу и остановите доверенный исполнитель. Сохраните обе версии профиля и квитанцию перехода.

### Остановка этого воркера

Остановите воркер сразу после разрешённых проверок, включая проверку приёма ниже, если она согласована. Используйте только выведенный идентификатор контейнера. Если сначала штатно выйти из оболочки, обработчик выхода попытается остановить воркер.

```sh
outpost_docker stop --time 30 "$worker_id"
trap - EXIT
outpost_docker container inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$worker_id"
```

Ожидаемый результат `exited 0 false`. При расхождении сохраните остановленный контейнер и результаты проверки для разбора. Не очищайте проект целиком.

## Подготовка первого источника

Откройте отдельную оболочку на доверенном источнике в корне проверенного комплекта. Задайте `ARCH` для проверенной архитектуры источника, как указано выше. Держите приёмник включённым только во время согласованной проверки. Заранее обеспечьте доступ от источника к прослушиваемому адресу по разрешённому маршруту. Если стенд не обеспечивает такую связь, остановитесь и согласуйте маршрут с владельцем. Не открывайте порт для обхода ограничения.

Используйте абсолютные пути без ссылок и завершающей косой черты. В приватный каталог `PRIVATE` с правами `0700` поместите собственные сертификат и ключ Ed25519 источника `source.crt`, `source.key`, доверенный `ca.crt`, открытый ключ владельца `public.json`, подписанный `authority.json` и **только** `data-owner.json` и `writer-key.json` из каталога эпохи. Нужны защищённая передача и режим `0600`. По независимым данным сверьте отпечаток открытого ключа, область и срок допуска, документ доверия. У источника есть ключ расшифрования.

Задайте `SOURCE_VOLUME` как отдельный пустой каталог на нужном смонтированном диске. В другой каталог `TREE` поместите только небольшой неизменяемый файл `sample.txt`. Отдельно сохраните эталонную копию и её атрибуты. Оставьте настройки, ключи, программы, результаты проверок и состояние вне `TREE`. Правило ниже включает всё дерево. Оно предусматривает одну копию, согласованность `best-effort` и лимиты 128 записей и 16 МиБ. Снимок приложения при этом не создаётся.

Для `TREE` и `SOURCE_VOLUME` нужны ext4, XFS или Btrfs с ненулевым идентификатором файловой системы (FSID). Проверьте оба пути в среде, где работает источник. Каталог на `tmpfs` или в записываемом слое OverlayFS контейнера не пройдёт проверку, даже если второй путь находится на подходящем диске.

Возьмите утверждённые владельцем `SOURCE_ID`, `NODE_ID`, `PROFILE_ID`, `ENDPOINT` и `DOMAIN_ID` из предыдущих шагов. Назначьте дереву отдельный постоянный `ORIGIN_ID` из 64 строчных шестнадцатеричных цифр. Для `volume-enroll` параметр `--node` обозначает идентификатор сертификата источника, для `source-probe` - идентификатор происхождения дерева.

```sh
set -eu
umask 077
op="$PWD/distribution/linux_$ARCH/outpost"
"$op" volume-probe --store "$SOURCE_VOLUME" --output "$PRIVATE/probe.json"
"$op" source-probe --store "$TREE" --node "$ORIGIN_ID" --output "$PRIVATE/tree.json"
```

Проверьте оба результата и фактические точки монтирования. Диск состояния и дерево источника должны оставаться на месте. У источника будет собственный каталог состояния. Адрес службы управления, входящий порт и доступ к облаку ему не нужны.

```sh
"$op" volume-enroll --store "$SOURCE_VOLUME" --input "$PRIVATE/probe.json" \
  --node "$SOURCE_ID" --epoch 1 --output "$PRIVATE/volume.json"
```

Для настройки в браузере перейдите сразу к [локальной панели источника](#локальная-панель-источника). Мастер создаст оба файла конфигурации. Для командной строки или ручной подготовки профиля продолжайте ниже.

```sh
SOURCE_PROFILE="$PRIVATE/source.json"
python3 -I - "$PRIVATE" "$SOURCE_VOLUME" "$TREE" "$ORIGIN_ID" "$SOURCE_ID" \
  "$NODE_ID" "$PROFILE_ID" "$DOMAIN_ID" "$ENDPOINT" <<'PY'
import json, pathlib, sys
root, volume, tree, origin, source, node, profile, domain, endpoint = sys.argv[1:]
p = pathlib.Path(root)
def read(name):
    return json.loads((p / name).read_bytes())
binding, view, grant = read("volume.json"), read("tree.json"), read("authority.json")
if (binding["scope"], binding["root"], binding["epoch"]) != (source, volume, 1):
    raise SystemExit("different state volume")
if (view["origin"], view["path"]) != (origin, tree):
    raise SystemExit("different source")
if (grant["source"], grant["ingress"], grant["profile"], grant["trust"]["domain"]) != (
    source, node, profile, domain
):
    raise SystemExit("different grant")
local = dict(format="outpost-bootstrap-2", volume=binding, directory=volume + "/runtime",
             node=source, ownerPublicKey=read("public.json")["publicKey"],
             certificateFile=str(p / "source.crt"), privateKeyFile=str(p / "source.key"),
             caFile=str(p / "ca.crt"), credentialFiles={})
selection = dict(rules=[dict(prefix=".", domain=domain)], domains={domain: True}, entryLimit=128)
capture = dict(id=profile, origin=origin, consistency="best-effort", selection=selection,
               maxSourceBytes=16777216, minimumCopies=1, copyTargets=[node])
bootstrap = dict(format="outpost-source-agent-1", local=local, profile=capture, tree=view,
                 dataKeyFile=str(p / "data-owner.json"), writerKeyFile=str(p / "writer-key.json"),
                 authorityFile=str(p / "authority.json"), endpoint=endpoint,
                 limits=dict(capacity=67108864, reserve=13421773, spool=16777216, telemetry=1048576))
with (p / "source.json").open("x") as f:
    json.dump(bootstrap, f)
PY
```

Проверьте `source.json` локально. Сверьте том, дерево, источник, приёмник, адрес HTTPS, допуск и бюджет с утверждённым профилем. Выберите один способ запуска. Для [локальной панели источника](#локальная-панель-источника) пропустите блок команд ниже. Кнопка настройки выполнит `source-init`.

### Запуск из командной строки

`source-init` нужен только при первой установке. `source-next` резервирует новую операцию. При ошибке `source-run` проверьте `source-status` с тем же профилем. Повторите `source-run` только после устранения причины и при `result.pending.action=RESUME`. При `RECONCILE_RECEIVER` или `RETIRE_UNSTARTED` сначала выполните указанную процедуру владельца. Не создавайте вторую операцию.

```sh
"$op" source-init --bootstrap "$SOURCE_PROFILE"
"$op" source-next --bootstrap "$SOURCE_PROFILE"
"$op" source-run --bootstrap "$SOURCE_PROFILE"
"$op" source-status --bootstrap "$SOURCE_PROFILE"
```

Перейдите к [проверке приёма](#проверка-приёма).

### Управление и источник на одном хосте

Запустите три сервиса с раздельными каталогами. [Служба управления](management-service.md) ведёт реестр. Оставьте её TLS-порт только во внутренней сети контейнеров. Веб-панели выдайте клиентский сертификат владельца с ограниченной областью доступа. Ключ подписи владельца храните отдельно. Источнику нужны внутренняя сеть и отдельная сеть для исходящей связи с приёмником. Только источник получает снимок на чтение. Открывать TCP-порты хоста не требуется.

Для закрытой веб-панели подготовьте отдельные каталоги с правами 0700. Каталог сокета подключите на запись. Каталог клиента (`ca.crt`, `client.crt`, `client.key`) и каталог импорта подключите на чтение с правами 0600 на файлы. Подготовьте [подписанные допуски](management-api.md#регистрация-первой-ноды) в `source.json` и `receiver.json`, а также точную подписанную конфигурацию приёмника в `policy.json`. Мастер рассчитан на первую редакцию, две доверенные ноды, один домен и один допуск источника.

```sh
python3 -I -B scripts/management_socket.py --directory /socket --port 38766 \
  --upstream https://control:9443 --private /client --inbox /inbox
```

Перенаправьте через SSH локальный порт 38766 на адресе обратной петли к пути сокета `/socket/management.sock` на хосте. Доступ к туннелю даёт права владельца. Используйте личный компьютер и закрывайте туннель после работы. Откройте `http://127.0.0.1:38766/setup?lang=ru`, при появлении ссылки **Открыть панель** перейдите по ней, сверьте идентификаторы и хеши, затем подтвердите. При обрыве повторите с теми же документами. У каждого завершённого действия своя квитанция. Для публикации мастер передаёт тот же SHA-256, который сервер подтвердил при предварительной проверке. Проверьте обе ноды на странице `/`. После подключения уберите каталог импорта и параметр `--inbox`.

В профиле управления через `relays` разрешите источнику читать конфигурацию только своего приёмника в согласованной области доступа. После публикации добавьте к запуску панели источника `--control-endpoint https://control:9443`. Агент сверяет подписанную политику с локальной копией при открытии страницы и перед подтверждённым действием. При потере связи агент может работать автономно, если ранее не было расхождения или отказа в доступе. При расхождении сверьте подписанную политику с установкой. Расписание и автоматическая замена политики при этом не включаются.

### Локальная панель источника

Для [управления расписанием из центра](source-scheduling.md#управление-расписанием-из-центра) установите модули панели той же редакции и укажите `--schedule-authority SERVICE_SPKI_SHA256` в дополнение к двум параметрам расписания ниже. Это откроет форму согласия. На источнике подтвердите сервис и минимальный интервал для профиля без расписания. Владелец выдаёт назначение в панели управления. Проверяйте квитанцию установки и историю резервного копирования раздельно.

Нужны Linux, Python 3.11+ и проверенные исходники той же ревизии, что и CLI. В корне исходников выполните одну из двух команд ниже. Для задания нужен один процесс панели и один приёмник с прямой связью. Используйте профиль без отдельного планировщика. Для управления интервалами из панели добавьте `--control-endpoint HTTPS_ORIGIN --schedule-console` и следуйте [руководству по расписанию](source-scheduling.md#расписание-в-панели-источника). Команду `source-init` выполнит кнопка настройки. Создайте доступный для записи каталог панели вне копируемого дерева от имени оператора с правами `0700`. Используйте абсолютные пути без символических ссылок.

#### Мастер первого запуска

**Доверенный администратор.** Выполните `source-probe` и `volume-enroll` по инструкции выше. Сохраните абсолютные пути из привязок. Дерево откройте процессу только для чтения, том состояния - для записи. Смонтируйте `/private` (`0700`) только для чтения. В нём должны быть только перечисленные файлы оператора с правами `0600`.

- `volume.json`, `tree.json`, `authority.json`, `public.json`
- `ca.crt`, `source.crt`, `source.key`, `data-owner.json`, `writer-key.json`

По пути `/policy.json` смонтируйте только для чтения действующую подписанную политику, которую уже проверил приёмник. Файл принадлежит оператору, права `0600`. Новая подпись не нужна. Подготовьте `/console` и задайте в `REVISION` проверенный хеш коммита из `outpost version` (40 строчных шестнадцатеричных цифр).

```sh
python3 -I scripts/source_console.py --enroll /private --directory /console \
  --op /opt/outpost/outpost --revision "$REVISION" --port 18765
```

**Обновление настроенного источника.** Между операциями остановите только панель источника. Сохраните исходный профиль, состояние, порт, точки монтирования и ключи. Для проверенной совместимой сборки добавьте к запуску с `--enroll` параметр `--upgrade-from ORIGINAL_REVISION`. В `--revision` укажите новый коммит. Используйте полные идентификаторы коммитов в нижнем регистре. Сохраняйте параметр при следующих запусках. На диске остаётся исходная привязка. Панель проверяет новую сборку до сверки состояния задания. Для отката на исходный совместимый образ верните прежнюю команду. Продолжайте прерванное задание только по предложению панели.

Если файловая система при оценке размера учитывает скрытые имена, успешное чтение может вернуть пустой список атрибутов. Ошибка чтения списка или доступного значения по-прежнему останавливает захват.

**Оператор.** [Откройте панель](#доступ-к-панели), выберите привязанный каталог и единственный адрес HTTPS из подписанной политики. Назовите задание и приёмник. По умолчанию мастер допускает до 128 записей. Задайте целое число МиБ в пределах половины разрешённого объёма, максимум 64 МиБ (32 МиБ для примера выше).

Перед передачей сверьте адрес, идентификатор приёмника, домен и срок допуска с утверждённой политикой. При расхождении остановитесь. После подтверждения мастер атомарно создаст `/console/enrollment` с файлами `source.json` и `console.json`. Отдельно выберите и активируйте сохранённый профиль. Повторный запуск той же командой откроет сохранённые настройки.

#### Большие каталоги источника

Для **нового** прямого источника установщик может положить закрытый `limits.json` рядом с `authority.json` и добавить к `--enroll /private` параметр `--enrollment-limits /private/limits.json`. Используйте тот же каталог установки с доступом только на чтение. Оставьте доступ к файлу только учётной записи источника. Укажите шесть полей, числовые ограничения задайте целыми числами.

| Поле                           | Значение                                                                                |
| ------------------------------ | --------------------------------------------------------------------------------------- |
| `format`                       | `outpost-source-enrollment-limits-1`                                                    |
| `profile`, `source`, `ingress` | Три точных идентификатора из подписанного допуска                                       |
| `maxMiB`                       | От 1 до 131072, не более половины `maxBytes` из допуска с округлением вниз до целых МиБ |
| `entryLimit`                   | От 1 до 32768 имён при обходе каталога                                                  |

Выберите в веб-панели объём и число записей в этих пределах. Начальные значения не превышают 64 МиБ и 128 записей. Сверьте оба числа, источник, назначение и исключения. Если за время проверки изменился файл или допуск, запустите мастер заново. Подтверждение сохраняет профиль без запуска копирования. Для повторного открытия файл лимитов больше не нужен. Параметр не меняет готовый профиль и несовместим с `--config`.

Локальный файл не может расширить подписанный допуск. Агент по-прежнему проверяет полномочия и соблюдает ограничения на объекты и место. Заранее проверьте свободное место приёмника и ограничения на объекты и метаданные. Увеличение предела обхода не резервирует место и не меняет бюджет тома источника. Для профиля больше 64 МиБ проверьте также [длительность попытки](source-scheduling.md).

#### Исключение локальных файлов и папок

При первом запуске оставьте **Исключения** пустыми, чтобы включить всё подключённое дерево. Чтобы исключить данные из этого профиля, укажите по одному точному пути в строке. Например, `work/cache` исключает этот каталог и его содержимое. Каталог `work/cache-old` остаётся в копии. Если исключить одну жёсткую ссылку, тот же файл не попадёт в копию и под другими именами в этом дереве.

Указывайте пути относительно выбранного корня через `/`. Проверьте написание и регистр, в том числе на экране подтверждения. Мастер не проверяет наличие совпадений, поэтому правило может действовать и для будущих файлов. Не допускаются шаблоны, абсолютные пути, пустые части пути, `.`, `..`, пробелы по краям частей пути, повторы и вложенные друг в друга исключения. Можно задать до 32 путей, каждый до 1024 байт UTF-8. Общий предел с разделителями LF составляет 4096 байт. Выбранный предел обхода учитывает исключённые объекты и каждое имя, включая разные жёсткие ссылки на один файл.

Сверьте пути, приёмник, срок доступа и объём. Кнопка **Изменить параметры** возвращает к форме. При подтверждении панель использует сохранённый в памяти выбор и отклоняет устаревшие формы и изменённые данные установки. Создание профиля не запускает копирование. Пути сохраняются в закрытом локальном профиле. Домен и приёмник остаются прежними. Исключения действуют на будущие захваты по этому профилю, не удаляют старые поколения и не меняют другие профили. Ранее настроенные источники сохраняют исходные правила.

#### Готовый профиль

Для прямого источника с одной обязательной копией и резервным приёмником [проверьте оба допуска и предыдущее поколение](source-agent.md#резервный-приёмник-в-панели-источника) до запуска локальной панели.

Чтобы периодически проверять установленный источник, [создайте локальное расписание для экспорта](prepared-exports.md#проверка-нового-экспорта-по-расписанию). Интервал задаёт частоту проверок агентом. Выпуском новых версий управляет само приложение.

Для подписанного экспорта приложения или снимка файловой системы только для чтения [подготовьте профиль производителя](prepared-exports.md#локальная-панель-источника) до открытия панели. Подписание и публикацию нового экспорта выполняйте отдельно от запуска копирования.

Для подготовленного источника с [обязательными атрибутами](prepared-exports.md) проверьте у производителя и агента вывод `outpost version`. Значение `preparedMetadataExport` должно быть `outpost-prepared-export-2`. Проверьте создание экспорта, захват и восстановление на целевой файловой системе, сравните числовых владельцев и значения ACL. Панель показывает требование без раскрытия имён. До отката сохраните совместимый читатель v2 вместе со всеми зафиксированными манифестами.

Если вы подготовили `source.json` вручную, используйте `--config` вместо мастера. Для обоих файлов конфигурации задайте владельцем оператора и установите права `0600`. В `/absolute/console.json` укажите в `op` проверенный исполняемый файл, а в `revision` - полный хеш его коммита.

```json
{
  "format": "outpost-source-console-1",
  "op": "/opt/outpost/outpost",
  "directory": "/var/lib/outpost/console",
  "port": 18765,
  "revision": "<40 hex commit>",
  "profiles": [
    {
      "id": "documents",
      "label": "Documents",
      "target": "Trusted receiver",
      "bootstrap": "/private/source.json"
    }
  ]
}
```

Запустите панель из корня исходников.

```sh
python3 -I scripts/source_console.py --config /absolute/console.json
```

#### Доступ к панели

Панель слушает только Unix-сокет с правами `0600`. На своём компьютере задайте `SOURCE_SSH` для подключения по SSH к источнику под учётной записью оператора. Мастер использует `/console/console.sock`. Для примера с `--config` замените путь на `/var/lib/outpost/console/console.sock`. Укажите путь, доступный учётной записи SSH.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18765:/console/console.sock "$SOURCE_SSH"
```

Откройте `http://127.0.0.1:18765/?lang=ru`. Выберите утверждённую пару источника и приёмника, один раз подтвердите настройку и отдельно подтверждайте каждый ручной запуск. Продолжайте прерванную операцию только при `RESUME`. Неопределённый результат блокирует новый запуск. Проверьте `source-status` с тем же профилем и попросите владельца сверить операцию. Отдельно [проверьте квитанцию](#проверка-приёма) и [восстановите файл](#восстановление-при-отключённом-источнике).

#### Ход ручного копирования

Используйте панель и CLI одной ревизии. Перед запуском и возобновлением панель проверяет, что в ответе `outpost help` поле `sourceProgress` равно `outpost-source-progress-1`. При несовпадении обновите оба компонента. Эта проверка не создаёт задание.

Нажмите **Обновить состояние** во время копирования. Панель покажет этап, прошедшее время и время последнего замера. Счётчик включает каталоги и жёсткие ссылки и растёт после сохранения очередной записи агентом. Для обычного файла отдельно показано число прочитанных байтов. При повторе отсчёт может начаться заново. Чтение последнего байта ещё не подтверждает приём файла. Если измерения нет, панель показывает «Неизвестно».

1. Чтобы прервать ручной запуск, поставьте отметку подтверждения и нажмите **Приостановить копирование**, пока кнопка доступна. Это можно сделать и без связи с центром. Панель отправляет сигнал только своему активному дочернему процессу `source-run`. На штатную остановку отводится до 30 секунд в пределах [выбранного времени на попытку](source-scheduling.md) (по умолчанию 10 минут). Закрытие страницы не останавливает копирование.
2. Обновите состояние. При позднем запросе паузы копирование может успеть завершиться. Панель сверяет операцию, номер и поколение, заново получает подписанную контрольную точку и проверяет квитанцию приёмника перед добавлением одной записи в историю. При временной ошибке нажмите **Повторить сверку**, если кнопка доступна. Копирование при этом не запускается. При повторном открытии панель также проверит сохранённую операцию.
3. Нажмите **Продолжить задание**, когда панель предложит это действие. Политика проверяется повторно. Агент может снова прочитать незавершённый файл и повторить передачу при потере подтверждения. Подмена операции, неожиданное поколение или конфликт контрольных точек блокируют дальнейшую работу. Сохраните закрытое состояние для разбирательства.

Панель передаёт `--capture-progress-fd FD` при прямом запуске `source-run` и для `source-schedule-pass`, если справка CLI сообщает `scheduleProgress` со значением `outpost-source-progress-1`. При работе по расписанию замеры поступают только во время разрешённого копирования. Это дескриптор локальной пары безымянных датаграммных сокетов Unix. Каждое сообщение занимает не более 256 байт и содержит только формат, этап, счётчики, время и при наличии замеры чтения. Пути не передаются. При задержках или разрыве связи часть замеров может пропасть. Подтверждением остаётся подписанный результат.

### Проверка приёма

На новом источнике требуются `result.phase=COMPLETE`, `result.sequence=1` и непустой `result.generation`. Сохраните идентификаторы операции и поколения. Панель уже сохраняет первую контрольную точку в `<каталог панели>/<id профиля>/1.json`. Мастер образует ID профиля из `source-` и первых 32 шестнадцатеричных цифр поля `profile` в `authority.json`. Команда ниже нужна только для запуска из командной строки.

```sh
"$op" source-checkpoint --bootstrap "$SOURCE_PROFILE" --output "$PRIVATE/checkpoint.json"
```

Сверьте `operation`, `generation`, `profile`, `domain`, `repository` и `epoch` с полученным статусом и отдельно сохранёнными данными доверия. Проверьте совпадение `receipt.ingress` с `NODE_ID`, операции и поколения в квитанции. В `copies` нужна запись для этого приёмника и поколения с `verification=ciphertext-readback`. Запуск воркера сам по себе сохранность копии не подтверждает. Сохраните контрольную точку за пределами источника.

#### Истёк срок допуска источника

После перезапуска локальная панель может показать диагностику выбранного прямого источника с одним приёмником. Для просмотра через CLI выполните `outpost source-expired-status --bootstrap /absolute/private/source.json`. Сохраните исходный подписанный допуск. Нужны установленный агент, исходный том, действительный сертификат клиента и свободная блокировка журнала. Команда откажет, если журнал занят, допуск уже продлён, запись запрещена или данные не прошли проверку.

| Локальное состояние   | Дальнейшие действия                                                                                            |
| --------------------- | -------------------------------------------------------------------------------------------------------------- |
| `IDLE` или `COMPLETE` | До следующего захвата [продлите допуск приёмника и источника](receiver-renewal.md).                            |
| `PREPARING`           | Проверьте, что попытка не началась. Если это подтвердилось, [закройте её по инструкции](source-settlement.md). |
| `ACTIVE`              | Сначала [сверьте результат с приёмником](source-settlement.md), затем выберите способ завершения попытки.      |

Диагностика не обращается к приёмнику, не продлевает права и не подтверждает наличие удалённой копии. После восстановления откройте панель в обычном режиме.

Если выбран источник с ручным запуском, после обслуживания приёмника доступно [продление через локальную панель](receiver-renewal.md). Чтобы проверить установленную редакцию, снова откройте панель с тем же новым допуском.

При приостановленном локальном расписании [продлевайте допуск и политику приёмника вместе](receiver-renewal.md). Сохраните исходные закрытые файлы установки. При каждом перезапуске панель источника проверит принятую пару документов. Возобновите расписание отдельно после онлайн-проверки.

### Восстановление при отключённом источнике

Остановите тестовый воркер по инструкции выше. Из `$OUTPOST_DATA/worker/domains/<domain>/<repository>/<epoch>/replica` скопируйте каталоги `catalogs` и `objects` отдельно в `REPLICA` и откройте копию только для чтения. На изолированной машине восстановления задайте в `op` абсолютный путь к проверенному исполняемому файлу `outpost` для этой архитектуры, `RECOVERY` с путём к ключу восстановления без права подписи, `TRUST` с путём к сохранённому `trust.json`, `GENERATION` из контрольной точки и абсолютный путь нового каталога `RESTORED`. Укажите эталон в `ORIGINAL`.

Для `RECOVERY`, `TRUST` и `REPLICA` задайте абсолютные пути. На машине восстановления доступ к ключу восстановления и `trust.json` должен быть только у владельца каждого файла. Используйте права `0400` или `0600` для обоих файлов. Команда отклонит `0644` даже для `trust.json`. Создайте родительский каталог для `RESTORED` и проверьте право записи в него. Сам каталог `RESTORED` оставьте для создания командой восстановления.

```sh
"$op" restore-replica --key "$RECOVERY" --trust "$TRUST" --store "$REPLICA" \
  --generation "$GENERATION" --output "$RESTORED"
cmp -- "$ORIGINAL" "$RESTORED/sample.txt"
```

Сравните также атрибуты файлов. При любом расхождении сохраните доказательства и предыдущую рабочую копию. Остановите проверку и устраните причину, прежде чем полагаться на новую копию или продолжать передачу.

## Общее хранилище

Выделите каждому владельцу отдельный корневой каталог воркера. В подписанной политике воркера задайте лимиты данных, резерва, очереди и телеметрии. Сопоставьте сумму лимитов со свободным местом на томе. Независимые квоты воркеров сами по себе не резервируют физическое место для всех владельцев.

В общем S3-совместимом хранилище или на сервере WebDAV ограничьте права каждой учётной записи префиксом её домена и репозитория. Проверьте полное восстановление для каждого домена отдельно, даже если исходные имена и содержимое файлов совпадают. Сам по себе префикс не ограничивает права доступа.

## Диагностика автономного восстановления

Команда `outpost-kit <команда> --help` выводит справку в стандартный поток вывода. Каждый параметр указывайте один раз. Для восстановления нужен один идентификатор версии из доверенной квитанции (64 строчные шестнадцатеричные цифры). Только `retire` принимает список через запятую.

При ошибке в стандартный поток ошибок выводится один код без путей и значений параметров. При выходе со статусом 1 проверьте параметры команды (`INVALID_ARGUMENT`), наличие и доступность исходных данных (`UNAVAILABLE`), соответствие комплекта, версии и ключа (`INCOMPLETE_OR_CORRUPT`). При `CONFLICT` выберите новое место назначения. Код `CANCELED` означает отмену. При статусе 7 (`AUDIT_UNCONFIRMED`) перед повтором проверьте каталог назначения и сверьте журнал. Файлы уже могут быть восстановлены.

При восстановлении обычного файла в Linux утилита работает с расширенными атрибутами и временем изменения через открытый дескриптор. На ядрах с поддержкой `AT_EMPTY_PATH` для `utimensat` ей не нужен смонтированный `/proc`. Это проверено только для обычных файлов.

Проверки нативной сборки запускают выбранный по манифесту `outpost-kit` после удаления исходного хранилища. Они сверяют байты, права, владельца, группу, время изменения и пользовательский атрибут, затем проверяют отказ без частичного результата для восьми вариантов повреждения или несоответствия входных данных.

## Сбой и откат

После сбоя подготовки вручную проверьте точку монтирования, образ и оба пути. Могли остаться образ или один из каталогов. Не повторяйте подготовку поверх них. Сохраните план и разберите причину сбоя до новой попытки с новыми путями.

При ошибке регистрации сохраните оба каталога и одобренный план для разбора. Не удаляйте маркер и не повторяйте инициализацию поверх существующего состояния. Перед изменением формата сохраните прежний образ, профили и отдельную пригодную для восстановления копию. Для отката используйте в изоляции совместимую версию читателя и копию до обновления. Перед возобновлением работы проверьте восстановленные байты и атрибуты. Для обращения за поддержкой сохраните сумму кандидата, версию, идентификатор образа и обезличенный результат. Не прикладывайте закрытые файлы.
