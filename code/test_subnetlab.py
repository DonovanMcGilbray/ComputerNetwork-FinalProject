"""Unit tests: every SubnetLab result is compared with Python's ipaddress."""
import ipaddress as ipa
import random
import unittest

import subnetlab as sl

CASES = ["172.16.20.77/27", "192.168.5.10/25", "192.168.5.200/25",
         "10.0.0.1/8", "8.8.8.8/32", "203.0.113.5/31", "100.64.3.9/22",
         "192.168.1.1/30", "1.2.3.4/0", "172.31.255.254/12"]
V6 = ["2001:db8:0:0:0:0:0:1", "2001:0db8:0000:0000:0000:0000:0000:0000",
      "fe80:0:0:0:a8bb:ccff:fedd:eeff", "2001:db8:0:1:0:0:0:1",
      "0:0:0:0:0:0:0:0", "2001:db8:0:0:1:0:0:1", "1:2:3:4:5:6:7:8",
      "2001:db8::", "::1", "1::", "ff02::1:ff00:1"]


def net(c):
    return ipa.ip_interface(c).network


class IPv4Tests(unittest.TestCase):
    def test_ip_roundtrip(self):
        for _ in range(200):
            n = random.getrandbits(32)
            self.assertEqual(sl.int_to_ip(n), str(ipa.IPv4Address(n)))
            self.assertEqual(sl.ip_to_int(str(ipa.IPv4Address(n))), n)

    def test_bad_addresses_rejected(self):
        for bad in ["256.1.1.1", "1.2.3", "a.b.c.d", "1.2.3.4.5", ""]:
            with self.assertRaises(ValueError):
                sl.ip_to_int(bad)

    def test_network(self):
        for c in CASES:
            ip, p = sl.parse_cidr(c)
            self.assertEqual(sl.int_to_ip(sl.subnet_info(ip, p)["network"]),
                             str(net(c).network_address), c)

    def test_broadcast(self):
        for c in CASES:
            ip, p = sl.parse_cidr(c)
            self.assertEqual(sl.int_to_ip(sl.subnet_info(ip, p)["broadcast"]),
                             str(net(c).broadcast_address), c)

    def test_usable_hosts(self):
        for c in CASES:
            ip, p = sl.parse_cidr(c)
            self.assertEqual(sl.subnet_info(ip, p)["usable"],
                             len(list(net(c).hosts())) if p >= 24 else
                             net(c).num_addresses - 2, c)

    def test_first_last_host(self):
        for c in CASES:
            ip, p = sl.parse_cidr(c)
            i = sl.subnet_info(ip, p)
            hosts = iter(net(c).hosts())
            self.assertEqual(sl.int_to_ip(i["first"]), str(next(hosts)), c)
            self.assertEqual(sl.int_to_ip(i["last"]),
                             str(net(c).broadcast_address - (0 if p >= 31 else 1)), c)

    def test_dotted_mask(self):
        for p in range(0, 33):
            self.assertEqual(sl.int_to_ip(sl.prefix_to_mask(p)),
                             str(net(f"10.0.0.0/{p}").netmask))

    def test_mask_to_prefix(self):
        for p in range(0, 33):
            self.assertEqual(sl.mask_to_prefix(sl.prefix_to_mask(p)), p)

    def test_non_contiguous_mask_rejected(self):
        with self.assertRaises(ValueError):
            sl.mask_to_prefix(sl.ip_to_int("255.0.255.0"))

    def test_parse_prefix_forms(self):
        self.assertEqual(sl.parse_prefix("/27"), 27)
        self.assertEqual(sl.parse_prefix("27"), 27)
        self.assertEqual(sl.parse_prefix("255.255.255.224"), 27)

    def test_block_size(self):
        for c in CASES:
            ip, p = sl.parse_cidr(c)
            self.assertEqual(sl.subnet_info(ip, p)["total"], net(c).num_addresses)

    def test_classify_matches_ipaddress(self):
        samples = ["10.1.1.1", "172.16.0.1", "172.31.255.255", "172.32.0.1",
                   "192.168.0.1", "192.169.0.1", "8.8.8.8", "127.0.0.1",
                   "169.254.1.1"]
        for s in samples:
            a, kind = ipa.ip_address(s), sl.classify(sl.ip_to_int(s))
            if a.is_loopback:
                self.assertEqual(kind, "loopback")
            elif a.is_link_local:
                self.assertEqual(kind, "link-local")
            elif a.is_private:
                self.assertTrue(kind.startswith("private"), s)
            else:
                self.assertEqual(kind, "public", s)


class SameSubnetTests(unittest.TestCase):
    def test_trick_case(self):
        a, b = sl.ip_to_int("192.168.5.10"), sl.ip_to_int("192.168.5.200")
        self.assertFalse(sl.same_subnet(a, b, 25))
        self.assertTrue(sl.same_subnet(a, b, 24))

    def test_random_against_ipaddress(self):
        random.seed(1)
        for _ in range(500):
            a, b, p = random.getrandbits(32), random.getrandbits(32), random.randint(0, 32)
            expected = (ipa.ip_network((a, p), strict=False)
                        == ipa.ip_network((b, p), strict=False))
            self.assertEqual(sl.same_subnet(a, b, p), expected)

    def test_bits_format(self):
        self.assertEqual(sl.bits(sl.ip_to_int("192.168.5.200")),
                         "11000000.10101000.00000101.11001000")


class VLSMTests(unittest.TestCase):
    def plan(self, x, extra=()):
        return sl.vlsm_plan(x << 24, 16, sl.company_requests(x) + list(extra))

    def test_no_overlap_and_inside_block(self):
        for x in (0, 7, 10, 42, 78, 99):
            rows, over = self.plan(x)
            self.assertEqual(over, [])
            nets = [ipa.ip_network((r["network"], r["prefix"])) for r in rows]
            for i, n1 in enumerate(nets):
                self.assertTrue(n1.subnet_of(ipa.ip_network((x << 24, 16))))
                for n2 in nets[i + 1:]:
                    self.assertFalse(n1.overlaps(n2))

    def test_each_subnet_fits_hosts_and_is_smallest(self):
        for r in self.plan(78)[0]:
            self.assertGreaterEqual((1 << (32 - r["prefix"])) - 2, r["hosts"])
            if r["prefix"] < 30:
                self.assertLess((1 << (32 - r["prefix"] - 1)) - 2, r["hosts"])

    def test_largest_first_order(self):
        sizes = [r["hosts"] for r in self.plan(78)[0]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_networks_aligned(self):
        for r in self.plan(78)[0]:
            self.assertEqual(r["network"] % (1 << (32 - r["prefix"])), 0)

    def test_waste_value(self):
        for r in self.plan(78)[0]:
            self.assertEqual(r["wasted"], (1 << (32 - r["prefix"])) - 2 - r["hosts"])

    def test_overflow_detected(self):
        rows, over = self.plan(78, [("Guest", 40000), ("Guest2", 40000)])
        self.assertTrue(over)

    def test_exact_fit_no_overflow(self):
        rows, over = sl.vlsm_plan(0, 24, [("A", 126), ("B", 126)])
        self.assertEqual(over, [])
        self.assertEqual([r["prefix"] for r in rows], [25, 25])
        rows, over = sl.vlsm_plan(0, 24, [("A", 126), ("B", 126), ("C", 2)])
        self.assertEqual(len(over), 1)

    def test_host_bits(self):
        self.assertEqual(sl.host_bits_for(2), 2)
        self.assertEqual(sl.host_bits_for(30), 5)
        self.assertEqual(sl.host_bits_for(31), 6)


class LPMTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routes = sl.load_routes("routes.csv")

    def expected(self, dest):
        d = ipa.ip_address(dest)
        m = [ipa.ip_network(r["text"]) for r in self.routes
             if d in ipa.ip_network(r["text"])]
        return max(m, key=lambda n: n.prefixlen)

    def test_all_destinations_match_ipaddress(self):
        for d in ["10.1.2.200", "10.1.2.50", "10.1.9.9", "10.200.1.1",
                  "172.16.20.77", "172.20.5.5", "192.168.5.10",
                  "192.168.5.200", "8.8.8.8", "1.1.1.1", "192.168.1.50"]:
            best, _ = sl.lookup(sl.ip_to_int(d), self.routes)
            self.assertEqual(ipa.ip_network(best["text"]), self.expected(d), d)

    def test_default_route_used_as_last_resort(self):
        best, m = sl.lookup(sl.ip_to_int("1.1.1.1"), self.routes)
        self.assertEqual(best["text"], "0.0.0.0/0")
        self.assertEqual(len(m), 1)

    def test_slash16_beats_slash0(self):
        best, m = sl.lookup(sl.ip_to_int("192.168.7.7"), self.routes)
        self.assertEqual(best["text"], "192.168.0.0/16")
        self.assertGreater(len(m), 1)

    def test_no_route_when_no_default(self):
        best, _ = sl.lookup(sl.ip_to_int("1.1.1.1"),
                            [r for r in self.routes if r["prefix"] > 0])
        self.assertIsNone(best)


class IPv6Tests(unittest.TestCase):
    def test_compress_matches_ipaddress(self):
        for s in V6:
            self.assertEqual(sl.v6_compress(sl.v6_to_int(s)),
                             ipa.IPv6Address(s).compressed, s)

    def test_expand_matches_ipaddress(self):
        for s in V6:
            self.assertEqual(sl.v6_expand(sl.v6_to_int(s)),
                             ipa.IPv6Address(s).exploded, s)

    def test_parse_matches_ipaddress(self):
        for s in V6:
            self.assertEqual(sl.v6_to_int(s), int(ipa.IPv6Address(s)), s)

    def test_random_roundtrip(self):
        random.seed(2)
        for _ in range(300):
            n = random.getrandbits(128)
            self.assertEqual(sl.v6_compress(n), ipa.IPv6Address(n).compressed)

    def test_bad_v6_rejected(self):
        for bad in ["1::2::3", "12345::1", "g::1", "1:2:3:4:5:6:7", ":1::2"]:
            with self.assertRaises(ValueError, msg=bad):
                sl.v6_to_int(bad)

    def test_same64(self):
        a, b = "2001:db8:1:2::1", "2001:db8:1:2:ffff::9"
        c = "2001:db8:1:3::1"
        self.assertTrue(sl.v6_same64(sl.v6_to_int(a), sl.v6_to_int(b)))
        self.assertFalse(sl.v6_same64(sl.v6_to_int(a), sl.v6_to_int(c)))
        for x, y in [(a, b), (a, c)]:
            self.assertEqual(sl.v6_same64(sl.v6_to_int(x), sl.v6_to_int(y)),
                             ipa.ip_network(x + "/64", strict=False)
                             == ipa.ip_network(y + "/64", strict=False))

    def test_eui64_known_value(self):
        # classic textbook example: 00:1A:2B:3C:4D:5E -> 021a:2bff:fe3c:4d5e
        self.assertEqual(sl.v6_compress(sl.eui64_address("00:1A:2B:3C:4D:5E")),
                         "fe80::21a:2bff:fe3c:4d5e")

    def test_eui64_matches_independent_calc(self):
        for mac in ["02:00:00:00:78:01", "aa:bb:cc:dd:ee:ff", "00-11-22-33-44-55"]:
            b = bytes(int(x, 16) for x in mac.replace("-", ":").split(":"))
            exp = bytes([b[0] ^ 2]) + b[1:3] + b"\xff\xfe" + b[3:]
            self.assertEqual(sl.eui64_iid(mac), int.from_bytes(exp, "big"))
            self.assertIn(ipa.IPv6Address(sl.eui64_address(mac)),
                          ipa.ip_network("fe80::/64"))


if __name__ == "__main__":
    unittest.main(verbosity=2)