# rewrite an IPv4 address as four 8-bit pieces

import argparse
import csv
import sys

def ip_to_int(text):
    # turns addresses into numbers
    pieces = text.strip().split(".")
    if len(pieces) != 4:
        raise ValueError("an IPv4 address needs 4 parts: " + text)
    number = 0
    for piece in pieces:
        if not piece.isdigit() or int(piece) > 255:
            raise ValueError("bad IPv4 address: " + text)
        number = number * 256 + int(piece)
    return number

def int_to_ip(number):
    # turns numbers into address
    octets = []
    for shift in (24, 16, 8, 0):
        octets.append(str((number >> shift) & 255))
    return ".".join(octets)

def bits(number):
    # show a 32-bit number in binary, grouped like an address
    return ".".join(format((number >> s) & 255, "08b") for s in (24, 16, 8, 0))

def prefix_to_mask(prefix):
    # return the 32-bit integer subnet mask for a given CIDR prefix length
    if prefix < 0 or prefix > 32:
        raise ValueError("prefix must be between 0 and 32")
    all_ones = 0xFFFFFFFF
    return (all_ones << (32 - prefix)) & all_ones

def mask_to_prefix(mask):
    # convert an integer subnet mask into CIDR prefix length
    ones = bin(mask).count("1")
    if prefix_to_mask(ones) != mask:
        raise ValueError(int_to_ip(mask) + " is not a valid mask")
    return ones

def parse_prefix(text):
    # accepts '25', '/25', or '255.255.255.128'
    text = text.strip().lstrip("/")
    if "." in text:
        return mask_to_prefix(ip_to_int(text))
    return int(text)

def parse_cidr(text):
    # turns address with subnet into (address as number, subnet mask)
    address, slash, prefix = text.partition("/")
    if slash == "":
        raise ValueError("write it like 172.16.20.77/27")
    return ip_to_int(address), parse_prefix(prefix)

def classify(number):
    # private addresses are reserved for inside homes and companies
    first, second = number >> 24, (number >> 16) & 255
    if first == 10:
        return "private (RFC 1918)"
    if first == 172 and 16 <= second <= 31:
        return "private (RFC 1918)"
    if first == 192 and second == 168:
        return "private (RFC 1918)"
    if first == 127:
        return "loopback"
    if first == 169 and second == 254:
        return "link-local"
    return "public"

def subnet_info(address, prefix):
    # work out everything about the subnet an address belongs to
    mask = prefix_to_mask(prefix)
    network = address & mask                    # host bits all set to 0
    host_part_all_ones = ~mask & 0xFFFFFFFF     # flip the mask: host bits = 1
    broadcast = network | host_part_all_ones    # host bits all set to 1
    total = 2 ** (32 - prefix)                  # every address in the subnet

    # the first address (network) and last (broadcast) are reserved
    # usable hosts = total - 2, with special cases:
    if prefix == 32:                            # a single host
        first, last, usable = network, network, 1
    elif prefix == 31:                          # point-to-point link
        first, last, usable = network, broadcast, 2
    else:
        first, last, usable = network + 1, broadcast - 1, total - 2

    return {"ip": address, "prefix": prefix, "mask": mask,
            "network": network, "broadcast": broadcast,
            "first": first, "last": last, "usable": usable,
            "total": total, "kind": classify(address)}

def same_subnet(a, b, prefix):
    # if A and B are the same after AND with the mask, they are on the same subnet
    mask = prefix_to_mask(prefix)
    return (a & mask) == (b & mask)

def host_bits_for(hosts_needed):
    # kepe adding bits until the subnet has room for everybody
    host_bits = 2
    while 2 ** host_bits - 2 < hosts_needed:
        host_bits += 1
    return host_bits

def vlsm_plan(block_start, block_prefix, requests):
    # split the block into different-sized subnets, placing the biggest ones first
    block_end = block_start + 2 ** (32 - block_prefix)
    next_free = block_start
    rows = []
    didnt_fit = []

    biggest_first = sorted(requests, key=lambda r: r[1], reverse=True)
    for name, hosts in biggest_first:
        host_bits = host_bits_for(hosts)
        size = 2 ** host_bits

        # round next_free up to a multiple of size
        if next_free % size != 0:
            next_free = next_free + size - (next_free % size)
        if next_free + size > block_end:    # ran out of room
            didnt_fit.append((name, hosts))
            continue
        rows.append({"name": name, "hosts": hosts, "prefix": 32 - host_bits,
                     "network": next_free, "first": next_free + 1,
                     "last": next_free + size - 2,
                     "broadcast": next_free + size - 1,
                     "wasted": size - 2 - hosts})
        next_free = next_free + size
    return rows, didnt_fit

def company_requests(x):
    # the department sizes using X
    return [("Engineering", 120 + x),
            ("Sales", 60 + x),
            ("HR", 25 + x % 10),
            ("Servers", 10 + x % 7),
            ("Link R1-R2", 2), ("Link R2-R3", 2), ("Link R1-R3", 2)]

def load_routes(filename):
    # read routes.csv
    routes = []
    with open(filename, newline="") as f:
        for row in csv.DictReader(f):
            address, prefix = parse_cidr(row["prefix"].strip())
            routes.append({"text": row["prefix"].strip(),
                           "prefix": prefix,
                           "network": address & prefix_to_mask(prefix),
                           "next_hop": row["next_hop"].strip(),
                           "iface": row["interface"].strip()})
    return routes

def lookup(destination, routes):
    # router picks the matching route with the longest prefix, return (winning route or None, list of every route that matched)
    matches = []
    for route in routes:
        if destination & prefix_to_mask(route["prefix"]) == route["network"]:
            matches.append(route)
    if not matches:
        return None, []
    winner = matches[0]
    for route in matches:
        if route["prefix"] > winner["prefix"]:
            winner = route
    return winner, matches

def explain(destination, routes):
    # pick a route and say if it won
    winner, matches = lookup(destination, routes)
    if winner is None:
        return None, "no route matches - packet dropped"
    if len(matches) == 1:
        return winner, "it is the only route that matches"
    others = [r["text"] for r in matches if r is not winner]
    return winner, ("longest match (/%d) beats shorter matches: %s" % (winner["prefix"], ", ".join(others)))

def v6_to_int(text):
    # turn an IPv6 address string into an integer
    text = text.strip().lower()
    if text.count("::") > 1:
        raise ValueError("'::' can only appear once")
    if "::" in text:
        left, right = text.split("::")
        left_groups = left.split(":") if left else []
        right_groups = right.split(":") if right else []
        missing = 8 - len(left_groups) - len(right_groups)
        if missing < 1:
            raise ValueError("too many groups")
        groups = left_groups + ["0"] * missing + right_groups
    else:
        groups = text.split(":")
    if len(groups) != 8:
        raise ValueError("an IPv6 address needs 8 groups")
    number = 0
    for g in groups:
        if len(g) == 0 or len(g) > 4:
            raise ValueError("bad group: " + g)
        number = number * 65536 + int(g, 16)
    return number

def v6_groups(number):
    # split the 128-bit number into 8 numbers of 16 bits
    return [(number >> (112 - 16 * i)) & 0xFFFF for i in range(8)]

def v6_expand(number):
    # full form: every group padded to 4 digits
    return ":".join(format(g, "04x") for g in v6_groups(number))

def v6_compress(number):
    # short form: drop leading zeros, and replace the longest run of all-zero groups with '::'
    groups = v6_groups(number)
    best_start, best_length = -1, 0
    i = 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_length:
                best_start, best_length = i, j - i
            i = j
        else:
            i += 1
    if best_length < 2:
        return ":".join(format(g, "x") for g in groups)
    left = ":".join(format(g, "x") for g in groups[:best_start])
    right = ":".join(format(g, "x") for g in groups[best_start + best_length:])
    return left + "::" + right

def v6_same64(a, b):
    # first 64 bits are the network part
    return (a >> 64) == (b >> 64)

def mac_to_bytes(mac):
    # turn a MAC address string into 6 numbers
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError("a MAC address has 6 parts")
    return [int(p, 16) for p in parts]

def eui64_iid(mac):
    # build the 64-bit interface ID from a MAC address
    b = mac_to_bytes(mac)
    b[0] = b[0] ^ 0b00000010        # flip the U/L bit
    eight_bytes = b[:3] + [0xFF, 0xFE] + b[3:]
    number = 0
    for byte in eight_bytes:
        number = number * 256 + byte
    return number

def eui64_address(mac, prefix="fe80::"):
    # network half from the prefix + interface ID from the MAC
    network_half = (v6_to_int(prefix) >> 64) << 64
    return network_half | eui64_iid(mac)

def cmd_info(args):
    ip, prefix = parse_cidr(args.cidr)
    i = subnet_info(ip, prefix)
    print("Address          :", int_to_ip(ip) + "/" + str(prefix))
    print("Mask             :", int_to_ip(i["mask"]), " (" + bits(i["mask"]) + ")")
    print("Network          :", int_to_ip(i["network"]))
    print("Broadcast        :", int_to_ip(i["broadcast"]))
    print("First host       :", int_to_ip(i["first"]))
    print("Last host        :", int_to_ip(i["last"]))
    print("Usable hosts     :", i["usable"])
    print("Block size       :", i["total"], "addresses")
    print("Type             :", i["kind"])

def cmd_same(args):
    prefix = parse_prefix(args.prefix)
    a, b = ip_to_int(args.a), ip_to_int(args.b)
    mask = prefix_to_mask(prefix)
    print("Mask /%d         : %s" % (prefix, bits(mask)))
    print("A                : %s (%s)" % (bits(a), args.a))
    print("A AND mask       : %s = %s" % (bits(a & mask), int_to_ip(a & mask)))
    print("B                : %s (%s)" % (bits(b), args.b))
    print("B AND mask       : %s = %s" % (bits(b & mask), int_to_ip(b & mask)))
    if a & mask == b & mask:
        print("Same network -> deliver directly")
    else:
        print("Different network -> send to gateway")

def cmd_vlsm(args):
    block = args.x << 24
    requests = company_requests(args.x)
    for extra in args.extra or []:
        name, _, count = extra.partition(":")
        requests.append((name, int(count)))
    rows, didnt_fit = vlsm_plan(block, 16, requests)
    print("Block %s/16" % int_to_ip(block))
    print("%-12s%5s %-7s%-16s%-16s%-16s%-16s%7s" % (
        "Name", "Need", "Prefix", "Network", "First", "Last", "Broadcast", "Wasted"))
    for r in rows:
        print("%-12s%5d /%-6d%-16s%-16s%-16s%-16s%7d" % (
            r["name"], r["hosts"], r["prefix"], int_to_ip(r["network"]),
            int_to_ip(r["first"]), int_to_ip(r["last"]),
            int_to_ip(r["broadcast"]), r["wasted"]))
    used = sum(2 ** (32 - r["prefix"]) for r in rows)
    print("\nAddresses used: %d of 65536 | wasted usable addresses: %d" % (
        used, sum(r["wasted"] for r in rows)))
    for name, hosts in didnt_fit:
        print("OUT OF SPACE: cannot fit %s (%d hosts)" % (name, hosts))

def cmd_lookup(args):
    routes = load_routes(args.routes)
    for text in args.dest:
        route, why = explain(ip_to_int(text), routes)
        if route is None:
            print("%-16s -> DROP | %s" % (text, why))
        else:
            print("%-16s -> %-18s via %-15s on %-5s on %-5s | %s" %(
                text, route["text"], route["next_hop"], route["iface"], why))

def cmd_v6(args):
    if args.op == "compress": 
        for s in args.items:
            print(s, " ->", v6_compress(v6_to_int(s)))
    elif args.op == "expand":
        for s in args.items:
            print(s, " ->", v6_expand(v6_to_int(s)))
    elif args.op == "same64":
        a, b = v6_to_int(args.items[0]), v6_to_int(args.items[1])
        print("first 64 bits A:", v6_expand(a)[:19])
        print("first 64 bits B:", v6_expand(b)[:19])
        print("same /64" if v6_same64(a, b) else "different /64")
    elif args.op == "eui64":
        for mac in args.items:
            first = mac_to_bytes(mac)[0]
            print("MAC", mac)
            print(" first byte %s -> flip U/L bit -> %s" %(
                format(first, "08b"), format(first ^ 2, "08b")))
            print(" interface ID:", v6_expand(eui64_iid(mac))[20:])
            print(" link-local :", v6_compress(eui64_address(mac)))

def cmd_hostcheck(args):
    # check if destinations are sent directly (same network) or to the gateway
    ip, gw = ip_to_int(args.ip), ip_to_int(args.gateway)
    prefix = parse_prefix(args.mask)
    info = subnet_info(ip, prefix)
    print("My address %s/%d  network %s  broadcast %s" % (
        args.ip, prefix, int_to_ip(info["network"]), int_to_ip(info["broadcast"])))
    print("Gateway on my subnet?", "yes" if same_subnet(ip, gw, prefix) else "NO")
    routes = [
        {"text": int_to_ip(info["network"]) + "/" + str(prefix), "prefix": prefix,
         "network": info["network"], "next_hop": "on-link", "iface": "local"},
        {"text": "0.0.0.0/0", "prefix": 0, "network": 0,
         "next_hop": args.gateway, "iface": "local"}]
    for text in args.dest or ["8.8.8.8", int_to_ip(info["first"] + 1)]:
        route, why = explain(ip_to_int(text), routes)
        if route["next_hop"] == "on-link":
            action = "deliver directly"
        else:
            action = "send to gateway " + route["next_hop"]
        print("  %-15s -> %-28s (%s)" % (text, action, why))

def main():
    parser = argparse.ArgumentParser(prog="subnetlab")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info"); p.add_argument("cidr"); p.set_defaults(run=cmd_info)

    p = sub.add_parser("same")
    p.add_argument("a"); p.add_argument("b"); p.add_argument("prefix")
    p.set_defaults(run=cmd_same)

    p = sub.add_parser("vlsm")
    p.add_argument("--x", type=int, required=True)
    p.add_argument("--extra", action="append", help="NAME:HOSTS")
    p.set_defaults(run=cmd_vlsm)

    p = sub.add_parser("lookup")
    p.add_argument("--routes", required=True)
    p.add_argument("dest", nargs="+"); p.set_defaults(run=cmd_lookup)

    p = sub.add_parser("v6")
    p.add_argument("op", choices=["compress", "expand", "same64", "eui64"])
    p.add_argument("items", nargs="+"); p.set_defaults(run=cmd_v6)

    p = sub.add_parser("hostcheck")
    p.add_argument("ip"); p.add_argument("mask"); p.add_argument("gateway")
    p.add_argument("--dest", action="append"); p.set_defaults(run=cmd_hostcheck)

    args = parser.parse_args()
    try:
        args.run(args)
    except ValueError as error:
        print("error:", error)
        sys.exit(1)

if __name__ == "__main__":
    main()