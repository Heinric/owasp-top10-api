"""A05 Injection."""

import pytest

from tests.conftest import new_order


@pytest.mark.parametrize("payload", ["' OR 1=1 --", "x'; DROP TABLE orders; --", "%", "_"])
def test_search_input_is_data_not_sql_or_wildcards(client, alice, bob, payload):
    new_order(client, alice, item="Coffee beans")
    new_order(client, bob, item="Bob's tea")
    r = client.get("/orders", headers=bob, params={"item": payload})
    assert r.status_code == 200 and r.json() == []
    assert len(client.get("/orders", headers=alice).json()) == 1  # table still there


def test_quotes_in_data_are_stored_as_typed(client, alice):
    new_order(client, alice, item='Baker\'s "best" bread')
    found = client.get("/orders", headers=alice, params={"item": "Baker's"}).json()
    assert found[0]["item"] == 'Baker\'s "best" bread'


@pytest.mark.parametrize("sort", ["total_cents; DROP TABLE orders", "(SELECT password_hash FROM users)", "id"])
def test_order_by_only_accepts_allowlisted_columns(client, alice, sort):
    assert client.get("/orders", headers=alice, params={"sort": sort}).status_code == 422


def test_sorting_works_for_allowed_columns(client, alice):
    new_order(client, alice, item="B", total=200)
    new_order(client, alice, item="A", total=100)
    assert [
        o["item"] for o in client.get("/orders", headers=alice, params={"sort": "total", "desc": False}).json()
    ] == ["A", "B"]
