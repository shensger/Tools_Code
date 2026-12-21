from poe2_mcp.ninja import summarize_exchange, value_in_exalted
from poe2_mcp.trade import BUYOUT_FILTER, build_query, recommend_price, search_url, summarize_listings


def test_build_query_adds_buyout_filter_and_sort():
    body = build_query(name="Headhunter")
    q = body["query"]
    assert q["name"] == "Headhunter"
    assert q["status"] == {"option": "online"}
    assert q["filters"]["trade_filters"]["filters"] == BUYOUT_FILTER
    assert body["sort"] == {"price": "asc"}


def test_build_query_without_buyout_has_no_filters():
    body = build_query(item_type="Gold Ring", buyout_only=False)
    assert "filters" not in body["query"]
    assert body["query"]["type"] == "Gold Ring"


def test_summarize_listings_skips_unpriced():
    raw = [
        {"listing": {"price": {"amount": 2, "currency": "exalted", "type": "~b/o"}, "account": {"name": "a"}}, "item": {"name": "X"}},
        {"listing": {}, "item": {"name": "Y"}},
    ]
    rows = summarize_listings(raw)
    assert len(rows) == 1
    assert rows[0]["amount"] == 2 and rows[0]["seller"] == "a"


def test_recommend_price_converts_and_uses_buyouts_only():
    rows = [
        {"amount": 10, "currency": "divine", "price_type": "~b/o"},
        {"amount": 3, "currency": "exalted", "price_type": "~b/o"},
        {"amount": 5, "currency": "exalted", "price_type": "~price"},  # whisper, ignored
        {"amount": 1, "currency": "unknown", "price_type": "~b/o"},  # no rate, ignored
    ]
    rec = recommend_price(rows, {"exalted": 1.0, "divine": 100.0})
    assert rec["cheapest_exalted"] == 3
    assert rec["sample_size"] == 2
    assert rec["recommended_exalted"] == 501.5


def test_recommend_price_no_listings():
    rec = recommend_price([], {"exalted": 1.0})
    assert rec["recommended_exalted"] is None


def test_value_in_exalted_ratio():
    overview = {"lines": [{"id": "exalted", "primaryValue": 2.0}, {"id": "divine", "primaryValue": 200.0}]}
    assert value_in_exalted(overview, "divine") == 100.0
    assert value_in_exalted(overview, "missing") is None


def test_summarize_exchange_sorts_and_drops_missing():
    overview = {"lines": [
        {"id": "a", "primaryValue": 1.0},
        {"id": "b", "primaryValue": 9.0},
        {"id": "c"},
    ]}
    rows = summarize_exchange(overview)
    assert [r["id"] for r in rows] == ["b", "a"]


def test_search_url_format():
    assert search_url("Rise of the Abyssal", "abc123") == (
        "https://www.pathofexile.com/trade2/search/poe2/Rise%20of%20the%20Abyssal/abc123"
    )
