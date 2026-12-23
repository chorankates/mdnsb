# mdnsb

A terminal browser for mDNS / DNS-SD (Bonjour, Avahi) services on the local
network. It does what `dns-sd -B _services._dns-sd._udp local.` does, then
keeps going: it browses every service type it finds, resolves each instance to
a host, port, TXT record and addresses, and shows the result as a tree you can
regroup on the fly.

```
 mdnsb  by address · v4 · 15 groups · 35 services · 16 types
 ▸ 172.16.0.6  Living-Room.local       3 │ Hue Bridge - 63A942
 ▾ 172.16.0.13  c4299663a942.local     1 │ _hue._tcp · local
     Hue Bridge - 63A942  _hue._tcp:443  │
 ▸ 172.16.0.14  citrus.local           4 │ Host        c4299663a942.local
 ▸ 172.16.0.17  mba.local              4 │ Port        443
                                         │ Addresses   172.16.0.13
                                         │ TXT
                                         │ modelid     BSB002
```

## Install

```
go install github.com/chorankates/mdnsb@latest
```

or from a checkout:

```
make build                         # build ./mdnsb
make run                           # build and start the TUI (ARGS="-g type" to pass flags)
make json                          # browse for 5s, write services.json
make json JSON=out.json WAIT=10s   # choose the file and browse time
```

Works on macOS and Linux. It speaks mDNS itself in pure Go, so it needs
neither `dns-sd` nor Avahi, and it shares port 5353 happily with either.

## Usage

```
mdnsb                 # TUI, grouped by host
mdnsb -g type         # start grouped by service type
mdnsb -i en0          # only browse on en0
mdnsb -list -wait 5s  # no TUI: browse for 5s, print, exit
mdnsb -json           # same, as JSON
```

### Groupings

| key | grouping  | top level of the tree                        |
|-----|-----------|----------------------------------------------|
| `1` | address   | IP address (a service appears once per address) |
| `2` | host      | mDNS hostname, e.g. `nas.local`              |
| `3` | type      | service type, e.g. `_ssh._tcp`               |
| `4` | instance  | instance name, e.g. `Living Room`            |
| `5` | port      | port number                                  |
| `6` | protocol  | `tcp` / `udp`                                |
| `7` | interface | network interface the service was seen on    |

### Keys

| key                  | action                                   |
|----------------------|------------------------------------------|
| `↑` `↓` / `j` `k`    | move                                     |
| `→` / `l` / `enter`  | expand group                             |
| `←` / `h`            | collapse group / jump to parent          |
| `space`              | toggle group                             |
| `e` / `c`            | expand / collapse all                    |
| `g` `G` / `tab`      | next / previous grouping                 |
| `1`–`7`              | pick a grouping directly                 |
| `f`                  | cycle addresses shown: v4+v6, v4, v6     |
| `/`                  | filter (matches names, types, hosts, addresses, ports, TXT) |
| `esc`                | clear filter                             |
| `r`                  | re-query everything now                  |
| `J` `K`              | scroll the details pane                  |
| `q` / `ctrl-c`       | quit                                     |

The mouse works too: click to select, click a selected group to toggle it,
wheel to scroll either pane.

## Notes

- Services that leave politely (an mDNS "goodbye") stay in the tree, shown
  in gray with their last known details, and turn back to normal if they
  are announced again. In `-json` output they have `"gone": true`.
  Ones that just vanish linger until their record TTL runs out, which for
  most devices is 75 minutes, and are then removed; "Last seen" in the
  details pane shows how fresh an entry is.
- Only the `local.` domain is browsed (no wide-area DNS-SD).

## Layout

- `internal/mdns` – the mDNS querier: sockets, wire format, record cache
- `internal/tree` – grouping, sorting and filtering
- `internal/ui` – the tcell interface

Dependencies: [tcell](https://github.com/gdamore/tcell) for the terminal, and
`golang.org/x/net` + `golang.org/x/sys` for multicast socket options.
