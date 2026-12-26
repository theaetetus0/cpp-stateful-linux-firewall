#!/bin/bash

# Stop if any command fails
set -e

# Remove old lab if one exists
ip netns del box 2>/dev/null || true
ip link del v0 2>/dev/null || true

# Create box and a virtual cable. v0 on WSL side, v1 inside box
ip netns add box
ip link add v0 type veth peer name v1 netns box

# WSL side: 10.9.0.1
ip addr add 10.9.0.1/24 dev v0
ip link set v0 up

# box side: 10.9.0.2
ip -n box addr add 10.9.0.2/24 dev v1
ip -n box link set v1 up
ip -n box link set lo up

echo "Lab ready: WSL is 10.9.0.1, box is 10.9.0.2"