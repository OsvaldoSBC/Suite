"""Pruebas unitarias para los módulos del núcleo (ARP, Scanner, Calculadora IP, LLC)."""

import os
import socket
import tempfile
import unittest

from core.arp_proto import (
    build_arp_reply_frame,
    build_arp_request_frame,
    filter_arp_reply,
    format_hex_dump,
)
from core.arp_scanner import (
    analyze_targets_scope,
    build_cidr_targets,
    build_ip_range_targets,
    build_scan_targets,
    build_subnet_targets,
)
from core.ip_calc import (
    calculate_subnets,
    classify_ip,
    export_hosts_to_file,
    export_subnets_to_file,
)
from core.llc_analyzer import (
    SAMPLE_FRAMES,
    analyze_llc_frame,
    parse_frames_batch,
    parse_hex_frame,
)
from core.net_utils import get_arp_table, list_active_interfaces


class TestArpProtocol(unittest.TestCase):
    def test_build_request_and_reply_filters(self):
        mac_src = bytes.fromhex("0019d1ac2021")
        ip_src = socket.inet_aton("192.168.0.1")
        mac_dst = bytes.fromhex("0019d1ac1fca")
        ip_dst = socket.inet_aton("192.168.0.2")

        req = build_arp_request_frame(mac_src, ip_src, ip_dst)
        self.assertEqual(len(req), 60)
        self.assertEqual(req[0:6], b"\xff\xff\xff\xff\xff\xff")
        self.assertEqual(req[6:12], mac_src)
        self.assertEqual(req[12:14], b"\x08\x06")
        self.assertEqual(req[14:22], b"\x00\x01\x08\x00\x06\x04\x00\x01")
        self.assertEqual(req[22:28], mac_src)
        self.assertEqual(req[28:32], ip_src)
        self.assertEqual(req[32:38], b"\x00" * 6)
        self.assertEqual(req[38:42], ip_dst)

        rep = build_arp_reply_frame(mac_src, ip_src, mac_dst, ip_dst)
        self.assertEqual(len(rep), 60)
        checks = filter_arp_reply(rep, mac_src, ip_src, ip_dst)
        self.assertEqual(len(checks), 5)
        self.assertTrue(all(c.passed for c in checks))

        # Filtro debe fallar si la IP origen de respuesta no coincide
        wrong_rep = build_arp_reply_frame(
            mac_src, ip_src, mac_dst, socket.inet_aton("192.168.0.99")
        )
        checks_bad = filter_arp_reply(wrong_rep, mac_src, ip_src, ip_dst)
        self.assertFalse(checks_bad[3].passed)

        dump = format_hex_dump(req)
        self.assertIn("0000", dump)
        self.assertIn("ff ff ff ff ff ff", dump)


class TestArpScanner(unittest.TestCase):
    def test_target_builders(self):
        t = build_scan_targets("192.168.1.93", 1, 254)
        self.assertEqual(len(t), 254)
        self.assertEqual(t[0], "192.168.1.1")
        self.assertEqual(t[-1], "192.168.1.254")

        c, trunc = build_cidr_targets("10.0.0.0/29")
        self.assertFalse(trunc)
        self.assertEqual(len(c), 6)
        self.assertEqual(c[0], "10.0.0.1")

        rng, trunc_r = build_ip_range_targets("192.168.1.250", "192.168.2.5")
        self.assertFalse(trunc_r)
        self.assertEqual(len(rng), 12)
        self.assertEqual(rng[0], "192.168.1.250")
        self.assertEqual(rng[-1], "192.168.2.5")

        sub_t, trunc_s, _ = build_subnet_targets("192.168.1.68", "255.255.255.240")
        self.assertFalse(trunc_s)
        self.assertEqual(len(sub_t), 14)

        warns = analyze_targets_scope(["8.8.8.8", "8.8.8.9"], "192.168.1.68", "255.255.255.0")
        self.assertTrue(any("fuera de tu subred" in w for w in warns))


class TestIpCalculator(unittest.TestCase):
    def test_professor_example_190_0_0_0(self):
        # Ejemplo principal de Direccionamiento IP - 1, 2 y 3:
        # 190.0.0.0 -> Clase B, 255.255.0.0 -> 100 hosts == 500 subredes == /25
        for mode, val in [("hosts", 100), ("subnets", 500), ("prefix", 25)]:
            plan = calculate_subnets("190.0.0.0", mode, val)
            self.assertEqual(plan.classification.clase, "Clase B")
            self.assertEqual(plan.classification.base_mask, "255.255.0.0")
            self.assertEqual(plan.new_prefix, 25)
            self.assertEqual(plan.subnet_mask, "255.255.255.128")
            self.assertEqual(plan.subnet_count, 510)
            self.assertEqual(plan.hosts_per_subnet, 126)

            s1 = plan.get_subnet(1)
            s200 = plan.get_subnet(200)
            s510 = plan.get_subnet(510)
            self.assertEqual(s1.cidr, "190.0.0.128/25")
            self.assertEqual(s200.cidr, "190.0.100.0/25")
            self.assertEqual(s200.first_host, "190.0.100.1")
            self.assertEqual(s200.last_host, "190.0.100.126")
            self.assertEqual(s200.broadcast_ip, "190.0.100.127")
            self.assertEqual(s510.cidr, "190.0.255.0/25")

    def test_professor_private_rules(self):
        c192_priv = classify_ip("192.168.1.10", respect_class_private_rules=True)
        self.assertTrue(c192_priv.is_private)
        self.assertEqual(c192_priv.base_prefix, 16)
        self.assertEqual(c192_priv.base_mask, "255.255.0.0")

        c192_pub = classify_ip("192.167.0.1", respect_class_private_rules=True)
        self.assertFalse(c192_pub.is_private)
        self.assertEqual(c192_pub.clase, "Clase C")
        self.assertEqual(c192_pub.base_prefix, 24)

        c172_priv = classify_ip("172.17.0.0", respect_class_private_rules=True)
        self.assertTrue(c172_priv.is_private)
        self.assertEqual(c172_priv.base_prefix, 12)
        self.assertEqual(c172_priv.base_mask, "255.240.0.0")

        c10_priv = classify_ip("10.0.0.5", respect_class_private_rules=True)
        self.assertTrue(c10_priv.is_private)
        self.assertEqual(c10_priv.base_prefix, 8)

    def test_non_standard_bases_and_vlsm(self):
        # Subred de clase A tratada con base /16 (ejemplo 62.2.0.0/16 del video 1 y 2)
        p_vlsm = calculate_subnets("62.2.0.0", "prefix", 24, override_base_prefix=16)
        self.assertEqual(p_vlsm.subnet_count, 254)
        self.assertEqual(p_vlsm.hosts_per_subnet, 254)
        self.assertEqual(p_vlsm.get_subnet(2).cidr, "62.2.2.0/24")

        # Privada 172.16.0.0/12 dividida en subredes /16 (ejemplo del video 2)
        p_172 = calculate_subnets("172.16.0.0", "prefix", 16)
        self.assertEqual(p_172.subnet_count, 14)
        self.assertEqual(p_172.get_subnet(1).cidr, "172.17.0.0/16")
        self.assertEqual(p_172.get_subnet(14).cidr, "172.30.0.0/16")

        # Base rara (/19 y /25) en modo CIDR estándar y modo 2^n - 2
        p_rare = calculate_subnets(
            "172.20.0.0", "subnets", 4,
            respect_class_private_rules=False,
            classful_minus_two=False,
            override_base_prefix=19,
        )
        self.assertEqual(p_rare.new_prefix, 21)
        self.assertEqual(p_rare.subnet_count, 4)

        p_25 = calculate_subnets("192.168.1.128", "hosts", 6, override_base_prefix=25)
        self.assertEqual(p_25.new_prefix, 29)
        self.assertEqual(p_25.get_subnet(1).cidr, "192.168.1.136/29")

    def test_classification_details_and_supernetting(self):
        c192 = classify_ip("192.168.1.0", respect_class_private_rules=True)
        self.assertEqual(c192.clase, "Clase C")
        self.assertIn("Privada", c192.tipo_red)
        self.assertEqual(c192.base_prefix, 16)
        self.assertEqual(c192.base_network, "192.168.0.0")
        self.assertEqual(c192.ip_bin, "11000000.10101000.00000001.00000000")
        self.assertTrue(len(c192.first_octet_rule) > 0)

        c_pub = classify_ip("8.8.8.8", respect_class_private_rules=True)
        self.assertEqual(c_pub.clase, "Clase A")
        self.assertIn("Pública", c_pub.tipo_red)

        c_loop = classify_ip("127.0.0.1")
        self.assertIn("Loopback", c_loop.tipo_red)

        c_multi = classify_ip("224.0.0.1")
        self.assertEqual(c_multi.clase, "Clase D")
        self.assertIn("Multicast", c_multi.tipo_red)
        self.assertFalse(c_multi.subnettable)

        # Red única (prefijo == base)
        p_single = calculate_subnets("192.168.1.0", "prefix", 16, respect_class_private_rules=True)
        self.assertEqual(p_single.operation_kind, "single")
        self.assertEqual(p_single.subnet_count, 1)
        self.assertEqual(p_single.get_subnet(1).cidr, "192.168.0.0/16")

        # Supernetting: 192.167.1.0 (Clase C Pública /24) agrupada a /20
        p_sup = calculate_subnets("192.167.1.0", "prefix", 20)
        self.assertEqual(p_sup.operation_kind, "supernetting")
        self.assertEqual(p_sup.subnet_count, 16)
        summary = p_sup.get_supernet_summary()
        self.assertEqual(summary.cidr, "192.167.0.0/20")
        self.assertEqual(summary.host_count, 4094)
        self.assertEqual(p_sup.get_subnet(1).cidr, "192.167.0.0/24")
        self.assertEqual(p_sup.get_subnet(16).cidr, "192.167.15.0/24")
        sup_hosts = p_sup.get_subnet_hosts(1, start=1, count=3, full_supernet=True)
        self.assertEqual(sup_hosts[0], (1, "192.167.0.1"))

        # Modo CIDR: /31 y /32 permitidos, /100 bloqueado por límite de 32 bits IPv4
        p_31 = calculate_subnets("192.167.1.0", "prefix", 31, classful_minus_two=False)
        self.assertEqual(p_31.hosts_per_subnet, 2)
        p_32 = calculate_subnets("192.167.1.0", "prefix", 32, classful_minus_two=False)
        self.assertEqual(p_32.hosts_per_subnet, 1)
        with self.assertRaises(ValueError) as ctx:
            calculate_subnets("172.16.0.0", "prefix", 100)
        self.assertIn("32 bits", str(ctx.exception))

    def test_exports(self):
        plan = calculate_subnets("190.0.0.0", "hosts", 100)
        p_sup = calculate_subnets("192.167.1.0", "prefix", 20)
        with tempfile.TemporaryDirectory() as tmp:
            sub_path = os.path.join(tmp, "subredes.txt")
            host_path = os.path.join(tmp, "hosts_200.txt")
            sup_path = os.path.join(tmp, "hosts_superred.txt")
            n_sub = export_subnets_to_file(plan, sub_path)
            n_host = export_hosts_to_file(plan, 200, host_path)
            n_sup = export_hosts_to_file(p_sup, 1, sup_path, max_write=10, full_supernet=True)
            self.assertEqual(n_sub, 510)
            self.assertEqual(n_host, 126)
            self.assertEqual(n_sup, 10)
            with open(sub_path, encoding="utf-8") as f:
                self.assertIn("190.0.100.0/25", f.read())
            with open(host_path, encoding="utf-8") as f:
                self.assertIn("126. 190.0.100.126", f.read())
            with open(sup_path, encoding="utf-8") as f:
                self.assertIn("192.167.0.0/20", f.read())


class TestLlcAnalyzer(unittest.TestCase):
    def test_video_samples(self):
        # Trama 15: Información N(S)=2, N(R)=2, DSAP=F0 Ind, SSAP=F0 Comando
        r15 = analyze_llc_frame(parse_hex_frame(SAMPLE_FRAMES["Trama 15 (Información N(S)=2, N(R)=2)"]), "Trama 15")
        self.assertTrue(r15.is_llc)
        self.assertEqual(r15.len_or_type, 0x0086)
        self.assertIn("NetBIOS", r15.dsap_protocol)
        self.assertEqual(r15.dsap_ig, "Individual (0)")
        self.assertEqual(r15.ssap_cr, "Comando (0)")
        self.assertEqual(r15.frame_type, "Información (I)")
        self.assertEqual(r15.ns, 2)
        self.assertEqual(r15.nr, 2)

        # Trama 2: No Numerada SABME
        r2 = analyze_llc_frame(parse_hex_frame(SAMPLE_FRAMES["Trama 2 (No Numerada SABME)"]), "Trama 2")
        self.assertEqual(r2.frame_type, "No Numerada (U)")
        self.assertEqual(r2.unnumbered_mnemonic, "SABME")
        self.assertEqual(r2.pf_bit, 1)

        # Trama 3: No Numerada UA (SSAP=F1 Respuesta)
        r3 = analyze_llc_frame(parse_hex_frame(SAMPLE_FRAMES["Trama 3 (No Numerada UA)"]), "Trama 3")
        self.assertEqual(r3.frame_type, "No Numerada (U)")
        self.assertEqual(r3.unnumbered_mnemonic, "UA")
        self.assertTrue(r3.is_response)

        # Trama 8: Supervisión RR, N(R)=1, Final
        r8 = analyze_llc_frame(parse_hex_frame(SAMPLE_FRAMES["Trama 8 (Supervisión RR, 1 Final)"]), "Trama 8")
        self.assertEqual(r8.frame_type, "Supervisión (S)")
        self.assertEqual(r8.supervision_mnemonic, "RR")
        self.assertEqual(r8.nr, 1)
        self.assertEqual(r8.pf_label, "Final (1)")

    def test_batch_parsing(self):
        batch = "Trama 2\n" + SAMPLE_FRAMES["Trama 2 (No Numerada SABME)"] + "\nTrama 8\n" + SAMPLE_FRAMES["Trama 8 (Supervisión RR, 1 Final)"]
        items = parse_frames_batch(batch)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0][0], "Trama 2")
        self.assertEqual(items[1][0], "Trama 8")


class TestWin32NetUtils(unittest.TestCase):
    def test_win32_interfaces_and_arp_table(self):
        ifaces = list_active_interfaces()
        self.assertIsInstance(ifaces, list)
        table = get_arp_table()
        self.assertIsInstance(table, list)


if __name__ == "__main__":
    unittest.main()
