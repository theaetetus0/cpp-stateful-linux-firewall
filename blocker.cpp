#include <iostream>
#include "queue.h"

int main() {
    run_queue(0, [](const Packet& p, bool) {
        bool block = (p.proto == IPPROTO_TCP) && (p.dport == 23);
        std::cout << (block ? "DROP " : "ACCEPT ") << describe(p) << std::endl;
        return !block;
    });
}