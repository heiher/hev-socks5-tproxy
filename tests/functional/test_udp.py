"""UDP redirection: fullcone NAT, UDP-in-UDP and UDP-in-TCP."""
import concurrent.futures as cf
import os
import socket
import time

from hevtest import client
from hevtest.case import TProxyTestCase

MODES = ("udp", "tcp")


class UdpTest(TProxyTestCase):

    def test_unreachable_without_tproxy(self):
        self.assertIsNone(client.udp_echo(self.t4, self.bed.P_ECHO, b"x",
                                          0.6, 2))

    def echo(self, host, size=100, **kw):
        data = os.urandom(size)
        r, src = client.udp_request(host, self.bed.P_ECHO, data, **kw)
        return r == data, src

    def test_echo_both_modes_both_families(self):
        for mode in MODES:
            tp = self.tproxy(socks5={"udp": mode})
            for host in (self.t4, self.t6):
                for size in (1, 100, 1400):
                    with self.subTest(mode=mode, host=host, size=size):
                        ok, _ = self.echo(host, size)
                        self.assertTrue(ok)
            tp.stop()

    def test_max_size_datagram(self):
        self.tproxy()
        for host in (self.t4, self.t6):
            ok, _ = self.echo(host, 1472 if host == self.t4 else 1452)
            self.assertTrue(ok)

    def test_oversize_datagram_is_dropped(self):
        # datagrams beyond the 1500 byte buffer are discarded, the session
        # keeps working
        tp = self.tproxy()
        ok, _ = self.echo(self.t4, 8000, timeout=1.0, retries=1)
        self.assertFalse(ok)
        self.assertTrue(tp.proc.alive(), tp.log())
        ok, _ = self.echo(self.t4, 100)
        self.assertTrue(ok)

    def test_reply_comes_from_original_destination(self):
        # the user must see replies from the address it talked to, not from
        # the proxy
        for mode in MODES:
            with self.subTest(mode=mode):
                tp = self.tproxy(socks5={"udp": mode})
                for host in (self.t4, self.t6):
                    _, src = self.echo(host)
                    self.assertEqual(src, (host, self.bed.P_ECHO))
                tp.stop()

    def test_one_socket_many_destinations(self):
        self.tproxy()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for port in (self.bed.P_ECHO, self.bed.P_REFLECT):
                d = os.urandom(64)
                r, src = client.udp_request(self.t4, port, d, sock=s)
                self.assertEqual(r, d)
        finally:
            s.close()

    def test_fullcone(self):
        # The target answers from a different port than the one it was
        # contacted on.  A fullcone NAT delivers that to the user socket.
        for mode in MODES:
            with self.subTest(mode=mode):
                tp = self.tproxy(socks5={"udp": mode})
                d = os.urandom(64)
                r, src = client.udp_request(self.t4, self.bed.P_REFLECT, d)
                self.assertEqual(r, d, "no reply from another port")
                self.assertEqual(src, (self.t4, self.bed.P_REFLECT_FROM))
                tp.stop()

    def test_concurrent_sockets(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                tp = self.tproxy(socks5={"udp": mode})
                with cf.ThreadPoolExecutor(32) as ex:
                    futs = [ex.submit(self.echo, self.t4 if i % 2 else self.t6,
                                      200) for i in range(128)]
                    self.assertTrue(all(f.result()[0] for f in futs))
                tp.stop()

    def test_burst_without_udp_gso(self):
        self.addCleanup(self.bed.refuse_udp_gso, False)
        self.require(self.bed.refuse_udp_gso(True), "no IPsec support")
        self.tproxy()
        for host in (self.t4, self.t6):
            s = socket.socket(client._family(host), socket.SOCK_DGRAM)
            s.settimeout(3)
            try:
                for i in range(3):
                    sent = {os.urandom(1200) for _ in range(10)}
                    for p in sent:
                        s.sendto(p, (host, self.bed.P_ECHO))
                    got = set()
                    try:
                        while len(got) < len(sent):
                            got.add(s.recvfrom(2048)[0])
                    except socket.timeout:
                        pass
                    with self.subTest(host=host, burst=i):
                        self.assertEqual(len(got & sent), len(sent))
            finally:
                s.close()

    def test_session_survives_idle_timeout(self):
        # a short UDP timeout closes idle sessions; new traffic must work
        self.tproxy(misc={"udp-read-write-timeout": 1000})
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            d = os.urandom(32)
            self.assertEqual(client.udp_request(self.t4, self.bed.P_ECHO, d,
                                                sock=s)[0], d)
            time.sleep(2.5)
            d = os.urandom(32)
            self.assertEqual(client.udp_request(self.t4, self.bed.P_ECHO, d,
                                                sock=s)[0], d)
        finally:
            s.close()

    def test_udp_address_override(self):
        # udp-address replaces the relay address announced by the server
        self.tproxy(socks5={"udp-address": self.bed.socks_addr})
        ok, _ = self.echo(self.t4)
        self.assertTrue(ok)

    def test_udp_address_wrong(self):
        # a relay address that is not reachable must break UDP, not TCP
        self.tproxy(socks5={"udp-address": "192.0.2.77"})
        ok, _ = self.echo(self.t4, timeout=1.5, retries=1)
        self.assertFalse(ok)
        self.assertTrue(client.tcp_echo(self.t4, self.bed.P_ECHO, 100))

    def test_upstream_down(self):
        self.tproxy(socks5={"port": 1099})
        ok, _ = self.echo(self.t4, timeout=1.5, retries=1)
        self.assertFalse(ok)

    def udp_sessions(self, mode="udp"):
        # new sessions time out after 1 s, established ones after 60 s
        path = self.bed.tmpfile("tproxy.log")
        self.tproxy(socks5={"udp": mode},
                    misc={"log-file": path, "log-level": "debug",
                          "udp-new-timeout": 1000,
                          "udp-read-write-timeout": 60000})

        def released():
            if not os.path.exists(path):
                return 0
            with open(path, errors="replace") as f:
                return f.read().count("socks5 session udp destruct")
        return released

    def check_new_released(self, mode):
        # one-shot exchanges (e.g. DNS) are released after the new timeout
        released = self.udp_sessions(mode)
        for i in range(8):
            p = os.urandom(64)
            host = self.t4 if i % 2 else self.t6
            self.assertEqual(client.udp_echo(host, self.bed.P_ECHO, p), p)
        self.assertTrue(client.wait_for(lambda: released() >= 8, 5),
                        "released %d of 8" % released())

    def test_new_released_udp_in_udp(self):
        self.check_new_released("udp")

    def test_new_released_udp_in_tcp(self):
        self.check_new_released("tcp")

    def check_resume_after_idle_release(self, mode):
        # an idle session releases its stack after 1 s, it must still relay
        # in both directions afterwards, again after a second release
        self.tproxy(socks5={"udp": mode})
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            for i in range(3):
                p = os.urandom(1000)
                s.sendto(p, (self.t4, self.bed.P_ECHO))
                self.assertEqual(s.recvfrom(2048)[0], p)
                time.sleep(1.5)
        finally:
            s.close()

    def test_resume_after_idle_release_udp_in_udp(self):
        self.check_resume_after_idle_release("udp")

    def test_resume_after_idle_release_udp_in_tcp(self):
        self.check_resume_after_idle_release("tcp")

    def test_established_kept(self):
        # still active after 2 s with replies: the long timeout applies
        released = self.udp_sessions()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            end = time.time() + 2.5
            while time.time() < end:
                s.sendto(b"stream", (self.t4, self.bed.P_ECHO))
                self.assertEqual(s.recvfrom(2048)[0], b"stream")
                time.sleep(0.5)
            time.sleep(2.5)
            self.assertEqual(released(), 0)
            s.sendto(b"again", (self.t4, self.bed.P_ECHO))
            self.assertEqual(s.recvfrom(2048)[0], b"again")
            self.assertEqual(released(), 0)
        finally:
            s.close()
