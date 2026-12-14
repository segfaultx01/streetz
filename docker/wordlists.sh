#!/bin/sh
set -eu

SECLISTS_COMMIT=c4a05c45d5d2120bad53a2e9decdb860b0b516d3
DEST=/opt/streetz/wordlists

install -d "$DEST" "$DEST/api" "$DEST/passwords" "$DEST/usernames" "$DEST/fuzzing" "$DEST/variables"

while IFS='|' read -r sha path; do
  [ -n "$path" ] || continue
  case "$path" in
    Passwords/*) dir=passwords ;;
    Usernames/*) dir=usernames ;;
    Fuzzing/*) dir=fuzzing ;;
    Discovery/Variables/*) dir=variables ;;
    Discovery/Web-Content/api/*) dir=api ;;
    *) dir=. ;;
  esac
  name=$(basename "$path")
  curl -sSfL --retry 3 -o "$DEST/$dir/$name" "https://raw.githubusercontent.com/danielmiessler/SecLists/$SECLISTS_COMMIT/$path"
  printf '%s  %s\n' "$sha" "$DEST/$dir/$name" | sha256sum --check --strict --status
done <<'FILES'
47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a|Discovery/Web-Content/common.txt
6ab91eeb559ffc90ab6f439bd29f1bf469b7cb2f3073053ad9b9465f9fff8185|Discovery/Web-Content/big.txt
a85795c71df1269772054dfc13edda2fc80edaf24d59abcd98c8a62dd76d4820|Discovery/Web-Content/raft-large-directories.txt
b60bbf6c71a3b213061e23a0c4e98ba63e43dcb7e2de24307cb216a2c3d9771d|Discovery/Web-Content/raft-large-files.txt
e1fb3e8b3fe7db9f6e22173789848c8519516c7cf9a37bfd2aab4340606508e6|Discovery/Web-Content/raft-large-extensions-lowercase.txt
215bacfe96db21647fd18a762be51047901b16adb86a25d4a82c7c0dcd0c39ed|Discovery/Web-Content/quickhits.txt
91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f|Discovery/Web-Content/burp-parameter-names.txt
7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46|Discovery/Web-Content/api/api-endpoints.txt
6a99a4ad2a774c61298deab5c158e7847da06c387ad8c2c2aaf2022ff2fcf861|Discovery/Web-Content/api/api-seen-in-wild.txt
fa11d0d745e278754d2af09f928ee4e45f29d5934c576c92fde4866917393308|Discovery/Web-Content/api/objects.txt
d1932622ea70a456277b9b7a75749d5fccc0712ebc3b15c7f7791fcb21eb0bc8|Discovery/Variables/secret-keywords.txt
b71fcc11e8e0544ae6c414cd9a5c85024e1b76e865e4739dcd5469d8590bac15|Discovery/Variables/awesome-environment-variable-names.txt
68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce|Passwords/Common-Credentials/10k-most-common.txt
c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0|Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt
6a23e801cac67769788726912d187ae569a681dc1da57f8dac1bcadcf546f33e|Passwords/Common-Credentials/xato-net-10-million-passwords-1000.txt
552965785108905417702299cef0141415063c2bafb91f3ac25e929997cb6de4|Passwords/Common-Credentials/darkweb2017_top-1000.txt
5bc5e9cb580bbc5c02999b8f96694f692fbc24c140f814c917069aabee174529|Passwords/Common-Credentials/2025-199_most_used_passwords.txt
91ae15ff637c9187aa102dc180952840523a5eed024392c5d038e0305e658608|Passwords/Common-Credentials/500-worst-passwords.txt
6ebb74eaa70eea703c689e29810390008f47501591dc9d62f52ce0a96a287359|Passwords/Default-Credentials/default-passwords.txt
af5fb62a1458e053e17630c043306be6c7327738c3f93d1768a2bf1cc4ece45f|Passwords/Default-Credentials/default-passwords.csv
ed531059c4ccc15f4cbf3c76fc4eb58953d5dece6d1bd6fab231b86694113381|Passwords/Default-Credentials/tomcat-betterdefaultpasslist.txt
774952c118d8939037329d3dda78dbac793de4007a25dc3719918dc1a4936d91|Passwords/Default-Credentials/ssh-betterdefaultpasslist.txt
91891c00d643e3fdc8829d53308f0bc230760d01c23a7f98fac7fdb4a832a9cc|Passwords/Default-Credentials/mssql-betterdefaultpasslist.txt
fe9f167d823a9a70e597339ee8de54cb6313d91b532c30a9daeca80d265b28c0|Usernames/cirt-default-usernames.txt
b8532dd064a6ea410cbcc00afae347dccd9d6df83ad834a5500b5a2881229bdb|Usernames/Names/names.txt
dc44775d12dcdb4027017623ffaa935a018944839ce4b204ccb0c6ef566db5dd|Usernames/top-usernames-shortlist.txt
9bc3cee68d957ce65fef9d6803ab9c9c0c61c08248cfb45a25feb288c4658bb5|Fuzzing/big-list-of-naughty-strings.txt
2fe4a8e45cb25ced4cd21344744c7821acdf050ce07bf3299d7ef3529cacf1a3|Fuzzing/LFI/LFI-Jhaddix.txt
dcd7ccaa10ffbd06bfd8033a3df37ddf3de07933d5dfe8657f3b77bd851773dc|Fuzzing/LFI/Linux/LFI-gracefulsecurity-linux.txt
1b7ec661af015daa7d8d67d3c9032099275e346b503ec8686f8b7df4dca3ca69|Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt
e2750a3d0011c5c1ae281d335fdb6489693b58589e1229a4405a5853a2b0807d|Fuzzing/XSS/robot-friendly/XSS-Vectors-Mario.txt
7897685342bc26c0f2e717679beb582f2024637018e760fd1eed88957fae3634|Fuzzing/XSS/robot-friendly/XSS-Fuzzing.txt
bda828ad9ab0449d2e9aa545a6596456c585400f0c4c0ed59ac1f6dbb8bf1614|Fuzzing/template-engines-special-vars.txt
d803f6744dc162c960e1e695858000336f51cf602a6677791aa98564377f4c65|Fuzzing/template-engines-identification.txt
b952dfffaf73d5deefa5ea5dd722fa08bc31d0ef3744454a520229040d8c82b1|Fuzzing/Unicode.txt
069d26198474bdf4ec7fdb4d6cdcafb5176a7ddd7b726a89ba48afdc429cd3a9|Fuzzing/Databases/MySQL-Read-Local-Files.fuzzdb.txt
FILES
