# Первая копия файла и установка воркера

[English](../en/worker-install.md) | [Описание кандидата](release-notes.md)

Начните с локальной копии файла или установите воркер на чистом изолированном стенде. Используйте тестовые данные и учётные записи. Установщик оставляет воркер остановленным. Поддержка этой сборки в рабочей среде пока не заявлена.

## Проверка кандидата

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

## Локальная сборка образа воркера

Для проверки одного файла этот шаг не нужен. Для воркера используйте ту же проверенную распаковку и локальный Docker Engine с Unix-сокетом. Сохраните выведенный идентификатор образа для предварительной проверки и установки. Среда должна обеспечивать изоляцию cgroup, лимиты в один CPU, 768 МиБ памяти без подкачки и 128 процессов, корневую файловую систему только для чтения и временную файловую систему на 64 МиБ.

```sh
set -eu
image=$(docker build --quiet --network=none --pull=false --platform "linux/$ARCH" \
  --build-arg "TARGETARCH=$ARCH" --build-arg "REVISION=$REVISION" distribution)
OUTPOST_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
printf '%s\n' "$OUTPOST_IMAGE"
```

## Подготовка данных владельца

До создания каталогов убедитесь, что выбранный диск разблокирован и смонтирован. Вне распаковки подготовьте два новых каталога с абсолютными путями, правами `0700` и владельцем-оператором. Исключите ссылки и вложение одного каталога в другой. Укажите в `OUTPOST_DATA` пустой корень данных на этом диске, в `OUTPOST_PRIVATE` - закрытый каталог.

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

Установщик проверяет изоляцию до подключения закрытых файлов. Одноразовые контейнеры выполняются с отключённой сетью.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA"
```

В ответе должны быть `outpost-worker-install-1`, `initialized=false` и `started=false`. Сверьте образ, версию, архитектуру, UID/GID, узел, ревизию конфигурации и идентификаторы обоих каталогов с выбранными путями и точками монтирования. Только после одобрения присвойте `REVIEWED_PLAN_SHA256` значение `planSHA256` **из этого ответа**. Продолжайте в той же оболочке с теми же входными данными.

```sh
python3 -I install/bootstrap-worker.py --image "$OUTPOST_IMAGE" --revision "$REVISION" \
  --node "$NODE_ID" --private "$OUTPOST_PRIVATE" --data "$OUTPOST_DATA" \
  --approve "$REVIEWED_PLAN_SHA256"
test -s "$OUTPOST_DATA/.outpost-volume-1"
test -d "$OUTPOST_DATA/worker"
test -s "$OUTPOST_PRIVATE/worker.json"
```

Проверьте совпадение плана и идентификаторов, а также `initialized=true` и `started=false`. У worker появилась привязка тома с эпохой 1, политика сохранена локально. При отдельном разрешённом запуске подключите закрытый каталог только для чтения и подтвердите `ACTIVE` для нужного узла и ревизии конфигурации. Регистрация узла в центре в эту процедуру не входит.

### Проверка приёма

`ACTIVE` показывает локальное состояние воркера. После отдельно согласованного запуска проверьте приём на небольшом разрешённом наборе зарегистрированного источника. Выполните `source-next`, `source-run`, `source-status` и `source-checkpoint` с параметром `--bootstrap "$SOURCE_PROFILE"`. Для `source-checkpoint` задайте новый абсолютный путь в закрытом каталоге через `--output "$CHECKPOINT"`. Сверьте завершённую операцию, поколение и нужного получателя с квитанцией `ciphertext-readback`. Восстановите выбранный файл и сравните его с оригиналом. Если квитанции нет, перед повтором незавершённой операции проверьте адрес приёма, сертификат, маршрут и полномочия.

## Сбой и откат

При ошибке сохраните оба каталога и одобренный план для разбора. Не удаляйте маркер и не повторяйте инициализацию поверх существующего состояния. Перед изменением формата сохраните прежний образ, профили и отдельную пригодную для восстановления копию. Для отката используйте в изоляции совместимую версию читателя и копию до обновления. Перед возобновлением работы проверьте восстановленные байты и атрибуты. Для обращения за поддержкой сохраните сумму кандидата, версию, идентификатор образа и обезличенный результат. Не прикладывайте закрытые файлы.
