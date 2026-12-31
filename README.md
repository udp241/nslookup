nslookup

dns lookup tool for windows and linux. builds to nsl.exe so you can run it from win+r, like `nsl https://google.com`.

urls, domains, and ips all work. the scheme, path, query, port, and user/pass get stripped off before the lookup.

```
nsl google.com
nsl https://google.com
nsl http://google.com/search?q=test#top
nsl www.google.com:443/path
nsl 8.8.8.8
nsl http://[2606:4700:4700::1111]:443/
nsl -t MX google.com
nsl -t TXT -s 1.1.1.1 cloudflare.com
nsl -x 8.8.8.8
```

record types: A, AAAA, MX, NS, TXT, CNAME, SOA, PTR, SRV (default A and AAAA)

run it with no args for interactive mode. `set type=<TYPE>` changes the type, `server <ip>` changes the dns server, `exit` quits.

build with mingw:

```
gcc -O2 -Wall -s -static nslookup.c -o nsl.exe -lws2_32 -ldnsapi
```

build on linux:

```
make
```

or

```
gcc -O2 -Wall -s nslookup.c -o nsl
```

Discord: https://discord.gg/icmp
Telegram: https://t.me/ncahq
