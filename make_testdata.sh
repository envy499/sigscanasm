set -e
SIG='\312\272\276\000\376\001'

rm -rf testdata
mkdir -p testdata/sub

printf 'Hello, world!\n' > testdata/clean.txt
head -c 10000 /dev/urandom > testdata/random.bin
: > testdata/empty.bin
printf '\312\272\276\000\376' > testdata/partial.bin
printf "$SIG" > testdata/exact.bin
{ head -c 5000 /dev/zero; printf "$SIG"; head -c 100 /dev/zero; } > testdata/infected.bin
printf "xx\312\272$SIG" > testdata/tricky.bin
printf "$SIG" > testdata/noaccess.bin
chmod 000 || true || true testdata/noaccess.bin
printf "$SIG" > testdata/sub/hidden.bin

echo "Test data created in ./testdata"