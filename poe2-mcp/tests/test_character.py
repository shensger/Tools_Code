import hashlib
import base64

from poe2_mcp import auth
from poe2_mcp.character import summarize_character, summarize_item


def test_pkce_matches_rfc7636_example():
    # RFC 7636 appendix B test vector
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    got = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert got == expected


def test_make_pkce_produces_long_verifier_and_matching_challenge():
    verifier, challenge = auth.make_pkce()
    assert len(verifier) >= 43
    recomputed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == recomputed


def test_summarize_item_keeps_mods_and_socketed_gems():
    item = {
        "inventoryId": "Weapon",
        "name": "",
        "typeLine": "Crude Bow",
        "ilvl": 80,
        "frameType": 2,
        "implicitMods": ["+10% to Attack Speed"],
        "explicitMods": ["Adds 10 to 20 Physical Damage"],
        "socketedItems": [{"typeLine": "Fireball", "properties": [{"name": "Level", "values": [["20", 0]]}]}],
    }
    out = summarize_item(item)
    assert out["slot"] == "Weapon"
    assert out["rarity"] == "rare"
    assert out["explicit_mods"] == ["Adds 10 to 20 Physical Damage"]
    assert out["socketed"] == [{"name": "Fireball", "level": "20"}]


def test_summarize_character_counts_passives_and_drops_nothing_required():
    char = {
        "name": "Test",
        "class": "Witch",
        "level": 90,
        "league": "Standard",
        "equipment": [{"inventoryId": "Helm", "typeLine": "Hood"}],
        "passives": {"hashes": [1, 2, 3], "specialisations": {}},
        "skills": [{"typeLine": "Spark", "socketedItems": [{"typeLine": "Chain"}]}],
    }
    out = summarize_character(char)
    assert out["passive_nodes_allocated"] == 3
    assert out["passive_hashes"] == [1, 2, 3]
    assert out["skills"][0]["socketed_support_gems"] == ["Chain"]
    assert out["equipment"][0]["base"] == "Hood"
