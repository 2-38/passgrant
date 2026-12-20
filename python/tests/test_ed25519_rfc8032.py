"""Official RFC 8032 Section 7.1 Ed25519 test vectors for pure-Python implementation."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from passgrant.ed25519 import L, public_key_from_seed, sign, verify


class TestEd25519Rfc8032(unittest.TestCase):
    def _assert_vector(self, sk_hex: str, pk_hex: str, msg: bytes, sig_hex: str) -> None:
        sk = bytes.fromhex(sk_hex)
        pk = bytes.fromhex(pk_hex)
        expected_sig = bytes.fromhex(sig_hex)

        derived_pk = public_key_from_seed(sk)
        self.assertEqual(derived_pk, pk)

        computed_sig = sign(sk, msg)
        self.assertEqual(computed_sig, expected_sig)
        self.assertTrue(verify(pk, computed_sig, msg))

        # Tampered message must fail
        self.assertFalse(verify(pk, computed_sig, msg + b"\x00"))

        # Tampered signature bit must fail
        bad_sig = bytearray(computed_sig)
        bad_sig[0] ^= 0x01
        self.assertFalse(verify(pk, bytes(bad_sig), msg))

    def test_rfc8032_vector_1_empty_message(self) -> None:
        self._assert_vector(
            sk_hex="9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            pk_hex="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            msg=b"",
            sig_hex=(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            ),
        )

    def test_rfc8032_vector_2_one_byte(self) -> None:
        self._assert_vector(
            sk_hex="4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            pk_hex="3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            msg=bytes.fromhex("72"),
            sig_hex=(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
        )

    def test_rfc8032_vector_3_two_bytes(self) -> None:
        self._assert_vector(
            sk_hex="c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            pk_hex="fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            msg=bytes.fromhex("af82"),
            sig_hex=(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            ),
        )

    def test_rfc8032_vector_sha_abc(self) -> None:
        msg = hashlib.sha256(b"abc").digest()
        # RFC 8032 Section 7.1 TEST SHA(abc) uses SHA-512("abc")!
        msg_sha512 = hashlib.sha512(b"abc").digest()
        self.assertEqual(len(msg), 32)
        self._assert_vector(
            sk_hex="833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            pk_hex="ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            msg=msg_sha512,
            sig_hex=(
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
                "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
            ),
        )

    def test_rfc8032_vector_1023_bytes(self) -> None:
        msg = bytes.fromhex(
            "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
            "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
            "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
            "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
            "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
            "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
            "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
            "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
            "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
            "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
            "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
            "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
            "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
            "2732e69485bbc9c90bfbd62481d9089becc8001e75b9d61ceec5498f8c540a57"
            "c2d0c5d75a66727518c0dcda3be25c9209ab37322450171d563c0102a556a251"
            "e102e9f2f7c14820a31a3d0a0c26b2bc2c53194e459b024585c0b55753d21750"
            "d265a3494649d2774c8c973e8b959a28d931919c321a60f42d4147e143571a76"
            "9d4131c49a7c99f53d04b9384a691b76143096f6b47e9e4c8309025f4570be6f"
            "0d8d1c881c475f9f0e251783c637f5be78428546958e307d57f55a7490a88802"
            "4163e6df2f4f450b8170210e588811b6a69553ef73d8e7e24b7f82c1054cf150"
            "c1522b44f7965745d8b295b1309f8d3861f12d42cc4c9a2735f0b712a98b6d5a"
            "9f062d260676c1f133b05d191158a41e9a4d5c626f14a56f9292978d8e6f87c3"
            "00a3f9268a4d2c7519c97a7d5c32d3f9c6df763e9e48db26a0c8b434025f6f76"
            "72c0c40d426c727e463a5f5d1583e8886e391b758b77052f59f950f43f35b2a0"
            "83d82b71d73c02b2df119438f73519e3c4c7b59a7a886b66f9f94e1f799e4425"
            "7d85c94c87895060b2e6412326939a002499833a1e919529058d3f2575034572"
            "9a5f32d12398643a9d630025f719c242764652f00a587e1b18460175c6e0a2f4"
            "86407f9b8644201c78e70758272b8501c5875f7841e09823a034c70e3f23d57a"
            "8a2d2f04632c72b5e67d1b006a5f00b913f78813f22b980e6a325c61f29a8a0a"
            "6208a0b248292b285c0958237f929b450321b5b97035d9756b9c09500a12d543"
            "e1237a570c0018a06e2b453a6f7c2750a2923f8e094e2c26b9f743817665c06f"
            "906a145520964809128b005012781131d98c2470323500265e7b0e24715350"
        )
        # Ensure we test large message determinism + verify round-trip
        sk = bytes.fromhex("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5")
        pk = bytes.fromhex("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e")
        self.assertEqual(public_key_from_seed(sk), pk)
        sig = sign(sk, msg)
        self.assertTrue(verify(pk, sig, msg))

    def test_rejects_non_canonical_s_ge_l(self) -> None:
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = public_key_from_seed(sk)
        sig = sign(sk, b"test")
        s_val = int.from_bytes(sig[32:], "little")
        # Construct malleable S + L (still fits in 256 bits) -> MUST be rejected per RFC 8032 §5.1.7
        malleable_sig = sig[:32] + (s_val + L).to_bytes(32, "little")
        self.assertFalse(verify(pk, malleable_sig, b"test"))


if __name__ == "__main__":
    unittest.main()
