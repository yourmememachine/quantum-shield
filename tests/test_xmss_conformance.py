"""Conformance fixtures: XMSS-SHA2_10_256 (RFC 8391) outputs
produced by the reference C implementation of the RFC, pinned
as constants so this suite continuously proves that shield's
XMSS reproduces a conforming implementation byte-for-byte:
the same seed material yields the same public key, individual
leaves match, complete signature bodies match, and shield
verifies the reference-produced signatures.

Fixture provenance and inputs
-----------------------------
Parameter set: XMSS-SHA2_10_256 (OID 0x00000001 in the
reference implementation's numbering): n = 32, w = 16,
len = 67, h = 10, SHA-256 throughout.

Master seed: SHA-256 of the ASCII string
"qs-xmss-conformance-master-seed-v1" (MASTER_SEED_HEX below).

The reference implementation consumes the three RFC seeds
directly. They are the values shield derives from the master
seed by its documented domain-separated hashing -
SK_SEED = SHA256("QS-XMSS-SECRET-SEED" || master),
SK_PRF = SHA256("QS-XMSS-SK-PRF" || master),
PUB_SEED = SHA256("QS-XMSS-PUBSEED" || master) - and the 96
bytes SK_SEED || SK_PRF || PUB_SEED were the reference
keypair's seed input, so both sides start from identical RFC
seed material. (The master-to-seeds step is shield's own
key-derivation choice; the RFC does not specify it.)

Message: the ASCII string
"QS XMSS conformance test message v1".

REFERENCE_PUBLIC_KEY_HEX is the reference keypair's public
key (root || PUB_SEED); REFERENCE_LEAF0_HEX and
REFERENCE_LEAF5_HEX are its tree leaves 0 and 5;
REFERENCE_SIG0_HEX and REFERENCE_SIG5_HEX are its complete
2500-byte signature bodies (index || r || WOTS+ signature ||
authentication path) for the message at leaves 0 and 5.
shield's wire format prepends a 17-byte parameter-set header
to the body; the comparisons below account for exactly that
framing and nothing else.
"""
import hashlib
import unittest

from shield import xmss

MASTER_SEED_HEX = "5998a90262b5ed971b240cdc5af7e3ae628303d9f53675d1905cd60432866274"
SK_SEED_HEX = "75ca2c2d460ad779c1ef09ca6643597b0f350fab0e772f17c2002b218b3fd28d"
SK_PRF_HEX = "48bf6227a0aaded0d3aeca9acef8012c9ccc574fc4ebdf70c696533e9f3c4906"
PUB_SEED_HEX = "d05d84b6d92d8bdcbbb69d538ec323e062350812b794fd2f3e31aa53a412f52b"
MESSAGE = b"QS XMSS conformance test message v1"

REFERENCE_PUBLIC_KEY_HEX = (
    "77fdf8b305443488e6e8f56fdaafe9a888c0345cac2ccac19e8b5587bddae30c"
    "d05d84b6d92d8bdcbbb69d538ec323e062350812b794fd2f3e31aa53a412f52b"
)

REFERENCE_LEAF0_HEX = (
    "da9039286ec8320a7c2e90be1c41bd5e5635269c4c56897dcff6c4fc8bfda110"
)

REFERENCE_LEAF5_HEX = (
    "47267a73510b2647b361798acf507a170aa71aefb0b3c2ca1ad9bf722ec88372"
)

REFERENCE_SIG0_HEX = (
    "00000000daef40b37f40f4b1aef02bb2c7de76f98b5c70613abd1b868be60381"
    "cbfb981ffc9b1e4c4bf8794eccc6a969aac068f0c42617ddffde207abff2e0e0"
    "96eee1ee096a42eeeaa690166837765153557079df51a0e8e18cac59a323dc34"
    "e9f9b305c44cc53e14becb4dd5b620a6857a9d62b7bbbb41abea6da90a0b8175"
    "22aeca391aa8351b34724b40df30bc514a46eb81a28cd304ede28333504f940e"
    "29111b5b4c06b1ca76f554db43b9fb2ea770a0491036c5ceede9690301b3f22b"
    "4a382cdc3cc804a5241d2e9d7468abe1056c96ad51a3c9952e4c3db71b9498f6"
    "825f6dae9ca071ddba306878f8d8b42bd8ff180fb89e93bb018cae18bd501861"
    "10dc05384ecf0d955d05c72c98d233af5279874643edab160d09965b4cf2611e"
    "43689b66fd937026d01b6cab8dd1679301c167a19e48eb0aac1026b103519554"
    "31f96ddd30268ed153db6ee8da9dd925baf199011d56467a87cf6e7f1de6c037"
    "a7203757693cc7759890b4be4cae994d686c4f86b12ed522e75f844f984b727f"
    "6ab3ba34bc65a1ec0908256eaa7187d9789b015b8874b448877b0d2601306ec7"
    "6f212bde693713942388c15c5cd0094b43ae7c3c6bd7121118a0bdeaa8cf07c0"
    "6b05595428773128ca7e389947139b7fea27806072c8324a706e28fca31cbfe7"
    "0421d59bcd2f5500bc6466ff326a6986fdb861f8c3e2a3f759485e79cb979086"
    "2bf344008ba0a78d297fe353e583738641632ef7d8836992c51bfc8bfcdbd106"
    "02c56a1d6add2788a3a49e6fcccdd25af4ec5e7a5a9a89202cce2387e21a4faa"
    "2a2fdc6f42e79be53c508527c77b4ea2f6d10be1e9e42b4ea8ff7e2f8600f427"
    "d51d2de6a9160ccd35ac19d6cf63c96033280aeeb14b3d4e8fc574421a345008"
    "e1c1f548e412655c6460b156792444ea2596ece18a533c8a3383c363de8309ae"
    "32479123167bc4642c2f317112ca33f251667a08710be936d2e02f8da8796d09"
    "40218bfc69021703162a327288684ba1b204dc947cdd8c1716c78f1a777ef1c5"
    "b8e238de07196469b4f40f26b9bd8c2dabce433efb9aee77b86b856706b8bfe0"
    "62d7886f5ac5caa147ac136e52573d875a9cf25fdb11b6f5cb3abb0cc9a1c64d"
    "1f34eaab1f9d7f53b01e752dde86d811b33cc967555243908d1f33d0511e1bc2"
    "4b33693fdf4ba96abe04f9fdbab79e37291372ce15332dbba8892c4f84087cc6"
    "aa8842e30e58b7ab3689892f24fb125b48e8b63e4967cf4ec625d7cf961f9bef"
    "d5d693bcfa38147c49c15841ccb3a29cb447e31301b87d067948c8f7ab2a9e7d"
    "1a6e6dec083c32de291dd291f75c63581de639f7c3b714f133324e199ff23b0a"
    "91e159da46650823affc8152176683ca84694eebeeef6c45aebdf1b3bd4bfacb"
    "97d704ebc95914f63255756215674343383d4086bf05e38f91c6db39cf695d58"
    "0c8ca7e69f41e704fc410a361392952f11bfe244e16950caedeb31bed33af472"
    "e406f38f1a31921b5645c8979943f7ea8a9a8f219800b1f55cf875422e065238"
    "325349dc7fa3ecc511e6402e1652cd1f24e2214c87049f6a0f82dc7337da11ad"
    "04f1934e3b0349326079f1241a26c81ca894b0b036fc0185147a813ec6a3aef6"
    "93612b1f8cc91604f29ff912269c8a366bea0a4e44521cd3aa0c6d47b863b2a3"
    "b67ea365a6ed623e8d2cdfedc495d391e9283bd1eeb171b3dd9723867888514e"
    "af3410d2fdfbd6f0e8e79d8390f3d577dd85f2b974a317448ba9b3d3d1b9f077"
    "adc0c75a56a78038410d5eddb083047f250d1115edcad517210fbde8f1ed3a94"
    "1bbfa5409b24591b37280f69df562e190378b7c1bc3db4a1208e60611733e824"
    "f818f33b3b0b549bb2910ad1e5050d86ff66379290afa248441fd353c0cb4201"
    "c9a49d6d4f78f6717112f708457b66d92c69ea4d7b3de1c675f91cd188c67206"
    "6b5a41bb07dbe2eb9d063e14bbf81cdeebe5f2b0762f880d30314b834fc6d217"
    "d688b8b80c7eec9cba960f7a75cb449d7f51b7fafda818f82f46dd6ec65369d5"
    "e9467b3ec70da6fb2d2be9a24047c397eaf54e67ccc6e6f868705177409e85a6"
    "f7d8c7e15ea1d12721cd18d306ea7e5aa3b71bc5c6554d96b8638e0b7b45dd56"
    "3fd2d24f248e84decf2acd60d24ed91595201b8380f4af10f2e1b25453773ff5"
    "4900ebd6041fe4d26abea3e2802406ad8d43cd9534a61460f115d19220351c8a"
    "79ee1b0cb5c42f9ac85f7e585ad80643a9fe7f3f5854fc7471527bee37ddeda3"
    "50d6cf5ef8c56a31c597282ddb6a1dba370fece699af5604748ae211170ba783"
    "57a6569b64eb6ef3cb567ad6eefe360c8e79334305fffe16aca32af6a9bab6d2"
    "e40b5666db073eb9535f2e7ced2a8241234b4ec41d00aa0a96e7f9bc067eb792"
    "58e40ad2a17962a0d39d41a84203f5cb7ca733893279ecbca3da1ceb98415867"
    "a64ff721414b611b2fd6e5ec444f434a3d18ed3948837f2639057545909b77d5"
    "bb092f3bbc11c749bb198fca90ad9fe5e6bd3cf4a3708859af31e3cbf47df861"
    "af630dec955a6d015f3f03f3979cdea4dc4627de740d4983da4eaa48dfa98843"
    "c12b812fe8c8827f49df644c60e2cb7a798dc3f331c8825c7f9bbbbddb55560b"
    "f0d62788de9a72a0985ccade2e2692e07553672f39cbe05ef498b3af11c1b044"
    "689d22e4054ef0a0da4e9bb5831ea5bf83cfe7ea8c566c731f856defe9c8b822"
    "95dc2cafa82d699c1f7f915e238be94fbd112f7bd09b5a055517c019ad073fe4"
    "aece93300c817d1158f437c89b505e5176cad445b5198d1933ce7c2146863936"
    "4db9f0615d0c3d5927b9b821e21e3e5982e35cc7fd491e907658fa1db00b23c5"
    "f29a3dc4384651fa87a4f1644dab37cda86d69a3ec43766af3084da62a204de0"
    "c3095d0c9402cf3a8e1c763fb012199f446c6e7f8ce9b594dbbf87ac3e925ffc"
    "52aa996c01c99e601a3d1a28f0a131b5c0c2eca468a9a95dbbf0b00a6d5d3377"
    "72d760bf92e62f8c09f923ae6c6de5a6ef7c58c20080d4c716065a7b43c9dcda"
    "2d254bbe3debab46be061b753878dd3ebb479522b2261ae44520ef3b85678e63"
    "531e96a8c727e5cb96ed0f060ee8f12b9ca26a3c229943f8d6f9539a674c3af8"
    "e4cebbb3b5990143f9e6edb80fb03cb9abb9b02edf326c173fafd268d57a23d2"
    "f1230be155477702dc454e4ff16f02433e67df00f2a20761aec315cb50d1eabe"
    "49dde4e7ecafb2f94c416e350e3dd93fc7ab89bddd9055fe565b837e20e7b815"
    "a6b5085ce544fafe67b45c1a62959982a8ca7ee379582b7d195b50b3770d3882"
    "c272d96a36f66429933c2f180f2eac672cb94b45ad1aebd2ccd4b9d84a2c68c9"
    "e4d0e44293c796a57005858a9761f1e94e317164e5e559be899d47e44d3fe5cc"
    "39df0da97d6cf280b339581f45199a7b419d94386911aa516880294230718490"
    "67f0fd8aab596ed75bbecf384b70220a16047ea78279e676ea26667586f9ea39"
    "26e8d9de569cf5309481d307ce03c92e55e3af44022db82a4433a55d11089b3b"
    "95ea13b3"
)

REFERENCE_SIG5_HEX = (
    "0000000516dbf32b891f1e19a8bf7beeebca666e8ebfea02372ac6ba29e714a2"
    "e4217e07aaf641363d44dd195ef37a6709fbd94caa7d352161de8f7295ebd8ff"
    "31057f8346ae9b87497d5af80dcb7c9772e2b594dcb0326e623b72da98ae8987"
    "077dcc68ec176485df58ac5623b17daabf960caee3509a0bae82a2dbedf0a771"
    "021619f42d1b9aead59eaa90efd89524748dd3a6ce5593cd445ec5857281e924"
    "377f13fca46b3ab061a76755ae5296f49ca3b4ce9c574437d7b904811445bcc1"
    "ad1c702cbc37517ed2c594a6e81f0aad5940191e5967933b3a9b25f8028432e6"
    "e355fc197871794048e08e84b9e5a8b8c0aa34404b5ffaaab538a889c105c25c"
    "cd0fa8e2eddd475c15499f7bb90a9344d818aa88f4835bad5f27792111f6aff0"
    "479d306bd4d383491c6a4e3ab8c75c98bc79539adb96f9e01e9e2ed3a2b658db"
    "ae2a18b8ccd10dd84a09294bb5edfcc2522ed615aea15ec59ff639b0f56feece"
    "cf278e7ce4b11ffcfac82120681f0d32234facadd420220d9d772d25998cbe99"
    "2e441762a8d4c1dda6a99374186e0fa7a4a0de949799b18a3546d6330627a228"
    "befd475320f2ffcc7dd889d01e5842fbffda2bf4043933d8e1bfea0f1431f18d"
    "caffbb4833eac3719b3255884b226f8dc125f7e868d92e06aca2a1053338a629"
    "fb3ebf8136961173ab18397792813e2805e4046a818041c7c0f3401a2ab82688"
    "6b1a5876585a4c95c19f8d19a567aac91a35bb892810f54284ced8645bb1e2b4"
    "c7e66e7b9833c6fa399a5f45f1c12a4dd80f88e0ec5b451a7f8d58d9a10582bf"
    "47cfbc63ff6c9f4400e5019e66bacb872534cc5a453a6356860c0fab17ec21fe"
    "3eba269d913f16d0280a4b8b8022ccfbc23821b6a2088b857d2dae16bbb5a120"
    "b51121c944ff2268eb9795765ed6b6a9805e5d1802e1d433a58b0464f7884386"
    "fff61f82afbd7445b2692437f3af46661eaac6cc484ab596831b00f877cc970b"
    "ae393ee2605b1b98f7830e84c1f236f32cc5285d99a3da5736da3fc0d57f01c9"
    "440383df4e4935d3f07b7d7306a7ba85ae714f4e9a92c517d9084fe8ff734f85"
    "e5f7b07c8f00d2704389264c80cacf2a359b5c1ffdae5f0b8ce81af53eddac5b"
    "eddce1ad3f1ee8cf28f7704813729e662930c30b9ad22e3ea429256215202f52"
    "a16e98ccbf97b371472163239c3b9a8892fe9e014d2426a1af52197f5b3a216c"
    "ec39f5c77226716ae82153eaa99a5026280d80b34b4925c1e6cec41430326c0e"
    "9914c4fc8edbe4d893ed5a29f28fc797ab548870b12ed06bc54d42afcd96ad0c"
    "5339a873ff1affd4b01fc30f77e8ff2d044c6af4e0c91a8de3f68176b3bca4ba"
    "ef3016e88d8e22d718b575a50d125d7adfe613eaedcfcbf4260234178a469790"
    "d58546bf815f6b0910c6019b1d384bf542261a838bb37e35fda2cdd110d03bf7"
    "60af52957664a1f6dcc1bba956f03b69d83587f3b2060c35c2525c4e4848f489"
    "c5b74d94bc02765bf71f77e2ecdabdcb2599fe33f79c9a25376f5a8cecdaa783"
    "5f46660ec318e578f7905a570a1baa8a7bdac24b379e45d8bbbd1bac350ac1f9"
    "9818b9ec2586eb22e37497c82bc61425d5551a626f8a092e84d63dc6a2dd78d1"
    "524810589140540f0e360763cde4bef03b34beccaf54350631b6aca95cca7a22"
    "90424b5c742f7b83efd6a2c91a4868d7664254854325be289a3b866ea26b172f"
    "75bdb2079c2bcff94b6346e1fafa8df07ce3632bf5abe38f09ea2d9cfcf75722"
    "fc811a58b431978c57ad30705365a270d4edc1551490f1de66a8842340409afd"
    "f3937dcb23ec359e85cefb96476a0042b753f6df324f2e0392374083cdd0a174"
    "8394805a107714a68e71af2bdaccebf0ecdbf36543b048292495a2c64d605630"
    "b693d087f2d77eae3814c4cc3e08c9864a146a37b684faed03747c48ef47c78a"
    "3f955b1f2dcb9e40c6d5a2c8e28bc2dca6b15bbe0293332c1e0c9531432f21b5"
    "5fea4133a3665ce89e0aef0cb9372d14f54424576b41fa8286da30bae5b018b7"
    "21d1be984801d544e629732b818b3208cbaa68082156f4ae9a8524ce9541f18b"
    "289a3ff01a88a5d7fca4f4063d4156fa6c4a225b5c9de87512d4f1624a430f73"
    "dda3d97a4b903912bd60ca50cf9b27bb3d5c5fb1eafca8b02fd8d581ad29e245"
    "a295c357334f5814b536b507a7c2c24a5f5369de7ff0080e4cf972172dc4406b"
    "0e88602a8c544e212c7b3344da550d3ea935926f45bc62767208019ef84337fe"
    "1000422bd5c80cb3224a7a47d7e4a14b3ab7527c260e36999eb9ca7426ba70e6"
    "4e9b8eda00b9d968fbaa73db84211af3ce3f14ed1e2f91878667149b93274a43"
    "7d1e9a48faef7ed56544f793551fd3b7a06a82ae6ce0718d728735b23fcb3284"
    "700f078c348b3737484da1d1ed3934e47129855f22c12ec5b8147e550300d371"
    "9475e12cdc232ef9825f8d97b124385d7cc3f2297d0aa200a0693789e5fdc1f5"
    "48673fa7adffbf3dc7c283cec92dff954b1ddd6f20e6138bce6ee04766aade6e"
    "6b8b016a8a89f4ececc1c59b44e9fc6cc6a159a389da93a1a12fec5dcafde332"
    "f5c01a9c18bec53ad307bbb05504a3d12548ad27a5b8601dec7c27ecbd80bcfd"
    "f08d4e7b8e01ab9859423a70a6c71cf9a41c9edc549a60a7d418d8dc54429747"
    "168da27e4ced8684e0f02bc6df904bb303520d71ab1b68a8c45359f9abf76e3b"
    "e438dc71f87db5df73800a4079ec5bb394bd0fe23106d3201666aabbd1b0161d"
    "f83115548539c9b3b341326a54091a64feb92a3c5f05dbe31b779b00a4fcc32f"
    "4e776bd4eafca9cb30489ff15519dc3db5fd87dae5353e9eb3f52e139c238eee"
    "1ba08ab1317e20b55bd6ced337d6f46ec93cb581d2bb2c99a813fd13d7098ffb"
    "da728195afe7e44a0d245a3d5a1768b1b5443d6df13ca4a0e523162b20404cab"
    "f33f2c8490aa08cb742dba8f4f95141ed5e18603a600f4993150219a8f80e49e"
    "f06cf7e0f01ca62e4fba33f57ccebc30d3684d118d95956c000575b1df0798ae"
    "67c0d2fd96a7ee13fb37210a3add18ce09d253f8bcd01116ac1a93454f616ed8"
    "7a7129d1e02d5de21950b0a28b78452784d42758e65beb7b8d6e28f0eaa1592a"
    "54ddc4c60db4c4d6b467b543a2f5f1f2ff1dcd868d79bbef9aac00e98a8eeb3d"
    "00f01dd424239980ac334a4ed38f0bcfce83178b695408ab5591ac92d2c3a479"
    "a6f02ab5ecafb2f94c416e350e3dd93fc7ab89bddd9055fe565b837e20e7b815"
    "a6b5085ce544fafe67b45c1a62959982a8ca7ee379582b7d195b50b3770d3882"
    "c272d96a36f66429933c2f180f2eac672cb94b45ad1aebd2ccd4b9d84a2c68c9"
    "e4d0e44293c796a57005858a9761f1e94e317164e5e559be899d47e44d3fe5cc"
    "39df0da97d6cf280b339581f45199a7b419d94386911aa516880294230718490"
    "67f0fd8aab596ed75bbecf384b70220a16047ea78279e676ea26667586f9ea39"
    "26e8d9de569cf5309481d307ce03c92e55e3af44022db82a4433a55d11089b3b"
    "95ea13b3"
)


def _h(hexstr):
    return bytes.fromhex(hexstr)


def _derive_seeds(master):
    """The documented master-to-seeds derivation, restated
    here so the fixture relationship is checked rather than
    assumed."""
    return (
        hashlib.sha256(b"QS-XMSS-SECRET-SEED" + master).digest(),
        hashlib.sha256(b"QS-XMSS-SK-PRF" + master).digest(),
        hashlib.sha256(b"QS-XMSS-PUBSEED" + master).digest(),
    )


class TestXMSSReferenceConformance(unittest.TestCase):
    """Byte-level conformance against the pinned outputs of
    the reference C implementation of RFC 8391."""

    @classmethod
    def setUpClass(cls):
        cls.master = _h(MASTER_SEED_HEX)
        cls.keypair = xmss.keygen(cls.master)
        (cls.sk_seed, cls.sk_prf,
         cls.pub_seed) = _derive_seeds(cls.master)

    def _leaf(self, idx):
        addr = xmss.Address(typ=0, ots=idx).encode()
        pk, _sk = self.keypair.adapter.wots_keygen(
            self.sk_seed, addr)
        return xmss.ltree(self.pub_seed, idx, pk)

    def test_fixture_seed_derivation(self):
        self.assertEqual(self.sk_seed, _h(SK_SEED_HEX))
        self.assertEqual(self.sk_prf, _h(SK_PRF_HEX))
        self.assertEqual(self.pub_seed, _h(PUB_SEED_HEX))

    def test_public_key_matches_reference(self):
        self.assertEqual(self.keypair.public_key,
                         _h(REFERENCE_PUBLIC_KEY_HEX))

    def test_leaf0_matches_reference(self):
        self.assertEqual(self._leaf(0), _h(REFERENCE_LEAF0_HEX))

    def test_leaf5_matches_reference(self):
        self.assertEqual(self._leaf(5), _h(REFERENCE_LEAF5_HEX))

    def test_signature_leaf0_byte_identical(self):
        sig = self.keypair.sign_at_index(MESSAGE, 0)
        self.assertEqual(len(sig), xmss.SIG_SIZE)
        self.assertEqual(sig[17:], _h(REFERENCE_SIG0_HEX))

    def test_signature_leaf5_byte_identical(self):
        sig = self.keypair.sign_at_index(MESSAGE, 5)
        self.assertEqual(len(sig), xmss.SIG_SIZE)
        self.assertEqual(sig[17:], _h(REFERENCE_SIG5_HEX))

    def test_verifies_reference_signatures(self):
        header = bytes([len(xmss.PARAMETER_SET_ID)]) \
            + xmss.PARAMETER_SET_ID.encode("ascii")
        for body_hex in (REFERENCE_SIG0_HEX, REFERENCE_SIG5_HEX):
            self.assertTrue(xmss.verify(
                MESSAGE, header + _h(body_hex),
                _h(REFERENCE_PUBLIC_KEY_HEX)))

    def test_rejects_reference_signature_on_wrong_message(self):
        header = bytes([len(xmss.PARAMETER_SET_ID)]) \
            + xmss.PARAMETER_SET_ID.encode("ascii")
        for body_hex in (REFERENCE_SIG0_HEX, REFERENCE_SIG5_HEX):
            self.assertFalse(xmss.verify(
                b"QS XMSS conformance test message v2",
                header + _h(body_hex),
                _h(REFERENCE_PUBLIC_KEY_HEX)))


if __name__ == "__main__":
    unittest.main()
