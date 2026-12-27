// Build and run:
//   g++ -std=c++20 -g -fsanitize=address,undefined -Wall -Wextra tests.cpp -o tests && ./tests
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>
#include "packet.h"

using Bytes = std::vector<uint8_t>;

int failures = 0;

void check(bool ok, const std::string& name) {
    std::cout << (ok ? "PASS " : "FAIL ") << name << "\n";
    if (!ok) ++failures;
}

constexpr uint8_t FIN = 0x01, SYN = 0x02, RST = 0x04, ACK = 0x10;

void put16(Bytes& b, size_t at, uint16_t value) {
    b[at] = value >> 8;
    b[at + 1] = value & 0xFF;
}

Bytes make_ip(uint8_t proto, const Bytes& payload, uint8_t ihl = 5) {
    Bytes b(ihl * 4);

    b[0] = 0x40 | ihl;
    put16(b, 2, b.size() + payload.size());
    b[8] = 64;
    b[9] = proto;

    const uint8_t addresses[] = {10, 9, 0, 1, 10, 9, 0, 2};
    std::copy(std::begin(addresses), std::end(addresses), b.begin() + 12);
    b.insert(b.end(), payload.begin(), payload.end());

    return b;
}

Bytes make_tcp(uint8_t flags, uint8_t doff = 5) {
    Bytes b(20);

    put16(b, 0, 40000);
    put16(b, 2, 8080);
    b[12] = doff << 4;
    b[13] = flags;

    return b;
}

Bytes make_udp(size_t data_size, uint16_t length) {
    Bytes b(8 + data_size);

    put16(b, 0, 5000);
    put16(b, 2, 53);
    put16(b, 4, length);

    return b;
}

std::optional<Packet> parse(const Bytes& b) { return parse_ipv4(b.data(), b.size()); }

// ---- Tests ----

void test_ip() {
    auto p = parse(make_ip(IPPROTO_ICMP, Bytes(8)));
    check(p && p->proto == IPPROTO_ICMP, "ip: reads the protocol");
    check(p && p->src == 0x0A090001 && p->dst == 0x0A090002, "ip: addresses are in host order");
    check(p && p->sport == 0 && p->dport == 0, "ip: icmp has no ports");

    check(!parse({}), "ip: rejects an empty packet");
    check(!parse(Bytes(19, 0x45)), "ip: rejects 19 bytes, one short of a header");

    Bytes b = make_ip(IPPROTO_TCP, make_tcp(SYN));
    b[0] = 0x65;
    check(!parse(b), "ip: rejects version 6");

    b = make_ip(IPPROTO_TCP, make_tcp(SYN));
    b[0] = 0x44;
    check(!parse(b), "ip: rejects a header length under 20 bytes");

    b = make_ip(IPPROTO_ICMP, {});
    b[0] = 0x4F;
    check(!parse(b), "ip: rejects a header longer than the packet");

    b = make_ip(IPPROTO_TCP, make_tcp(SYN));
    put16(b, 6, 0x0001);
    check(!parse(b), "ip: rejects a later fragment");

    b = make_ip(IPPROTO_TCP, make_tcp(SYN));
    put16(b, 6, 0x4000);
    check(parse(b).has_value(), "ip: accepts the don't-fragment flag");
}

void test_tcp() {
    auto p = parse(make_ip(IPPROTO_TCP, make_tcp(SYN)));
    check(p && p->sport == 40000 && p->dport == 8080, "tcp: reads the ports");

    auto has = [](uint8_t flags, bool syn, bool ack, bool fin, bool rst) {
        auto q = parse(make_ip(IPPROTO_TCP, make_tcp(flags)));
        return q && q->syn == syn && q->ack == ack && q->fin == fin && q->rst == rst;
    };

    check(has(SYN, true, false, false, false), "tcp: SYN");
    check(has(ACK, false, true, false, false), "tcp: ACK");
    check(has(FIN, false, false, true, false), "tcp: FIN");
    check(has(RST, false, false, false, true), "tcp: RST");
    check(has(SYN | ACK, true, true, false, false), "tcp: SYN and ACK together");

    p = parse(make_ip(IPPROTO_TCP, make_tcp(SYN), 6));
    check(p && p->dport == 8080, "tcp: finds the ports after IP options");

    check(!parse(make_ip(IPPROTO_TCP, Bytes(19))), "tcp: rejects a cut-short header");
    check(!parse(make_ip(IPPROTO_TCP, make_tcp(SYN, 4))), "tcp: rejects a header length under 20 bytes");
    check(!parse(make_ip(IPPROTO_TCP, make_tcp(SYN, 15))), "tcp: rejects a header longer than the packet");
}

void test_udp() {
    auto p = parse(make_ip(IPPROTO_UDP, make_udp(30, 38)));
    check(p && p->sport == 5000 && p->dport == 53, "udp: reads the ports");
    check(parse(make_ip(IPPROTO_UDP, make_udp(0, 8))).has_value(), "udp: accepts a message with no data");
    check(parse(make_ip(IPPROTO_UDP, make_udp(1000, 1008))).has_value(), "udp: accepts 1000 bytes of data");

    check(!parse(make_ip(IPPROTO_UDP, Bytes(7))), "udp: rejects a cut-short header");
    check(!parse(make_ip(IPPROTO_UDP, make_udp(30, 7))), "udp: rejects a length under 8 bytes");
    check(!parse(make_ip(IPPROTO_UDP, make_udp(30, 39))), "udp: rejects a length longer than the packet");
}

void test_text() {
    check(ip_str(0x0A090001) == "10.9.0.1", "text: ip_str");
    auto p = parse(make_ip(IPPROTO_TCP, make_tcp(SYN)));
    check(p && describe(*p) == "TCP 10.9.0.1:40000 -> 10.9.0.2:8080", "text: describe");
}

void test_random_bytes() {
    std::srand(1);

    for (int i = 0; i < 200000; ++i) {
        Bytes b(std::rand() % 80);
        for (auto& byte : b) byte = std::rand();

        if (b.size() >= 20) {
            b[0] = 0x45 + std::rand() % 4;
            put16(b, 6, 0);
            b[9] = i % 2 ? IPPROTO_TCP : IPPROTO_UDP;
        }

        parse(b);
    }
    
    check(true, "random: 200000 packets, no bad reads");
}

int main() {
    test_ip();
    test_tcp();
    test_udp();
    test_text();
    test_random_bytes();
    std::cout << (failures ? std::to_string(failures) + " FAILED\n" : "All tests passed\n");
    return failures ? 1 : 0;
}
