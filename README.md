# kutwifi-inator

sends a shitload of TCP SYN packets at an ip. that's it. that's the whole program.

i built this because yes. if you use this on someone else's network, glhf :).

## building

you need rust. then:

```
cargo build --release
```

## running

```
sudo ./target/release/kutwifi-inator --destination-ip 192.168.1.1
```

needs root because raw sockets. it'll pick an interface on its own, or you can pass one with `--iface wlan0` or whatever yours is called.

ctrl-c stops it. it prints packets per second every 5 seconds.

works with ipv4 and ipv6. sends to port 1001, source port 1001, one SYN, over and over, as fast as it can.

## why the name

because.
