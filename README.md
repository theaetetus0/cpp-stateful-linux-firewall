# Stateful Linux Firewall in C++

A firewall for Linux, written in C++20. The kernel hands each packet to a
user-space program, which decides whether to accept or drop it. The finished
version will track connections, so replies to traffic you started are let in
and unexpected packets are not.

**This is a work in progress.** The test network, packet parser, sniffer and a
simple blocker are done. The blocker drops TCP port 23 (telnet) and accepts all
other valid IPv4 packets. Configurable rules come next.

## Progress

| Stage | What it adds | Status |
|-------|--------------|--------|
| Test network | An isolated network to try the firewall in | Done |
| Packet parser | Turns raw bytes into addresses, ports and TCP flags | Done |
| 1. Sniffer | Captures and prints live packets with libpcap | Done |
| 2. Blocker | Accepts or drops real packets through NFQUEUE | Done |
| 3. Rule engine | Rules in a config file, first match wins, default deny | Next |
| 4. Connection tracking | Allows replies to known connections | Planned |
| 5. Rate limiting and logging | Slows floods and records each decision | Planned |

## How it will work

```text
packet -> kernel (nftables) -> queue 0 -> firewall program
                 ^                              |
                 +------- accept or drop -------+
```

`firewall.nft` tells the kernel to send packets to queue 0. The firewall
program reads each one, parses it, and sends back its decision.

## Files

| File | Purpose |
|------|---------|
| `packet.h` | Parses IPv4, TCP and UDP headers into a `Packet` struct |
| `sniffer.cpp` | Prints live packets from a network interface |
| `queue.h` | Receives packets from the kernel queue and sends back each decision |
| `blocker.cpp` | Drops TCP port 23 and accepts other valid packets |
| `tests.cpp` | Tests for the packet parser |
| `firewall.nft` | nftables rules that send packets to queue 0 |
| `lab.sh` | Builds the test network |

### The packet parser

`parse_ipv4` returns a `std::optional<Packet>`, which is empty if the bytes
aren't a complete, valid packet. Whoever sends a packet controls every byte
in it, so each length is checked before it's used. Later fragments are
rejected too, because they don't contain port numbers.

## Getting started

You will need Linux. Developed on Ubuntu 24.04 under WSL2.

```sh
sudo apt install g++ libpcap-dev libnetfilter-queue-dev nftables tcpdump curl
```

### Create the test network

```sh
sudo bash lab.sh
ping -c 2 10.9.0.2
```

This creates a network namespace called `box`, which acts like a second
computer joined to yours by a virtual cable. Your side is `10.9.0.1` and `box`
is `10.9.0.2`. It disappears on reboot, so run the script again when you need
it.

### Run the sniffer

Start a web server in `box` and leave it running:

```sh
sudo ip netns exec box python3 -m http.server 8080
```

In a second terminal, build and start the sniffer. The filter is optional:

```sh
g++ -std=c++20 -O2 -Wall -Wextra sniffer.cpp -o sniffer -lpcap
sudo ./sniffer v0 "tcp port 8080"
```

In a third terminal, run `curl http://10.9.0.2:8080/`. The sniffer shows the TCP
handshake first:

```text
TCP 10.9.0.1:40230 -> 10.9.0.2:8080 [SYN]
TCP 10.9.0.2:8080 -> 10.9.0.1:40230 [SYN] [ACK]
TCP 10.9.0.1:40230 -> 10.9.0.2:8080 [ACK]
```

The sniffer only sees copies of packets, so it can't block anything.

### Load the nftables rules

Always load them inside `box`, so a mistake can't cut off your own network:

```sh
sudo ip netns exec box nft -f firewall.nft            # load
sudo ip netns exec box nft list ruleset               # inspect
sudo ip netns exec box nft delete table ip myfw       # remove
```

The rules use `bypass`, so packets are accepted when no firewall program is
running.

### Run the blocker

With the rules loaded, build the blocker and start it inside `box`:

```sh
g++ -std=c++20 -O2 -Wall -Wextra blocker.cpp -o blocker -lnetfilter_queue
sudo ip netns exec box ./blocker
```

Start a web server on port 23 in another terminal, and keep the one on port
8080 running:

```sh
sudo ip netns exec box python3 -m http.server 23
```

Then try both ports:

```sh
curl -m 2 http://10.9.0.2:8080/    # works
curl -m 2 http://10.9.0.2:23/      # times out
```

The blocker prints each decision:

```text
ACCEPT TCP 10.9.0.1:54522 -> 10.9.0.2:8080
DROP TCP 10.9.0.1:36040 -> 10.9.0.2:23
```

Press Ctrl+C to stop it. Port 23 then works again, because of `bypass`.

### Run the tests

```sh
g++ -std=c++20 -g -fsanitize=address,undefined -Wall -Wextra tests.cpp -o tests && ./tests
```

## Limitations

- Only IPv4 is handled. IPv6 traffic isn't filtered.
- This is a learning project, do not rely on it to protect a real machine.
