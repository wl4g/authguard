#!/bin/sh
set -eu
# Agave Test Validator ignores --bind-address for these native RPC listeners.
iptables --wait -C INPUT ! -i lo -p tcp -m multiport --dports 18899,18900,18901 -j REJECT 2>/dev/null \
    || iptables --wait -I INPUT 1 ! -i lo -p tcp -m multiport --dports 18899,18900,18901 -j REJECT
readlink /proc/self/ns/net > /run/solana-network/ready
