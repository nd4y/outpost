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
