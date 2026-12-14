import json
from datetime import datetime
import pytest
from test_hklib import _vectors
pytest.importorskip("pydantic", reason="Schémas testés dans l'image API")
from app.schemas import Batch
from app.checks import check
from app.hklib import key_fingerprint


def samples():
    return [json.loads(p.read_text(encoding="utf8")) for p in
            sorted((_vectors().parent / "sample-corpus").glob("0*.json"))]


def test_cases():
    cases = samples()
    first = Batch.model_validate(cases[0])
    results = [check(Batch.model_validate(x), x, 6, key_fingerprint(first.public_key),
                     first.created_at) for x in cases]
    assert results == [None, None, None, "signature", None, None, "pow", "clock"]
    assert cases[4]["batch_id"] == cases[5]["batch_id"]


@pytest.mark.parametrize("date", ["2026-01-01", "2026-01-01T00:00:00+01:00",
                                  "2026-01-01 00:00:00Z", 123])
def test_dates(date):
    with pytest.raises(ValueError):
        Batch.model_validate(dict(samples()[0], created_at=date))


def test_canonical_original_scalars():
    from app import hklib
    from app.checks import EVENT_FIELDS, to_json
    for batch in samples():
        for raw in batch["logs"]:
            assert to_json({k: raw[k] for k in EVENT_FIELDS}) == hklib.canonical_json(raw)
    special = dict(raw, free_text='é œ خشب \\ " \n \t \x1f 😀 \u2028',
                   timestamp="2026-12-14T01:01:01.123456+03:00")
    assert to_json({k: special[k] for k in EVENT_FIELDS}) == hklib.canonical_json(special)
