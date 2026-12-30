import pandas as pd
import pytest

from app.cleaning import clean_dataframe, detect_types, fuzzy_deduplicate, validate_cell


def test_detect_types():
    df = pd.DataFrame({"email": ["a@x.com", "b@y.org"], "age": ["29", "34"], "name": ["Asha", "Rahul"]})
    t = detect_types(df)
    assert t["email"] == "email"
    assert t["age"] == "numeric"
    assert t["name"] == "text"


def test_validate_cell():
    assert validate_cell("bad-email", "email") == "invalid email"
    assert validate_cell("a@x.com", "email") is None
    assert validate_cell("123", "phone") == "invalid phone"
    assert validate_cell("+91 98765 43210", "phone") is None
    assert validate_cell("not-a-date", "date") == "invalid date"
    assert validate_cell("2026-01-05", "date") is None
    assert validate_cell("thirty", "numeric") == "invalid number"


def test_clean_drops_invalid_rows_and_reports_them():
    df = pd.DataFrame({
        "name": ["Asha", "Rahul", "Priya"],
        "email": ["asha@example.com", "rahul-at-example.com", "priya@example.com"],
        "age": ["29", "thirty", "34"],
    })
    cleaned, errors, stats = clean_dataframe(df)
    assert len(cleaned) == 2
    assert stats["rows_removed_invalid"] == 1
    assert any(e["column"] == "email" and e["row"] == 3 for e in errors)


def test_fuzzy_dedup_keeps_most_complete_record():
    df = pd.DataFrame({
        "name": ["Asha Sharma", "Asha Sharma", "Rahul Verma"],
        "email": ["asha@example.com", "asha@example.com", "rahul@example.com"],
        "phone": [None, "+91 98765 43210", "+91 90000 00000"],
    })
    out, removed = fuzzy_deduplicate(df, ["name", "email"])
    assert removed == 1
    assert len(out) == 2
    kept = out[out["name"] == "Asha Sharma"].iloc[0]
    assert kept["phone"] == "+91 98765 43210"


def test_sample_file_cleans_end_to_end():
    from app.cleaning import read_input

    df = read_input("sample_data/messy_customers.csv")
    cleaned, errors, stats = clean_dataframe(df, dedup_columns=["name", "email"])
    # 8 rows in: 1 invalid (Rahul), 2 duplicate groups (Asha, Meera) -> 5 out
    assert stats["rows_in"] == 8
    assert stats["rows_out"] == 5
    assert stats["rows_removed_invalid"] == 1
    assert stats["rows_removed_duplicates"] == 2
    assert "asha@example.com" in cleaned["email"].values  # lowercased
    assert "rahul-at-example.com" not in cleaned["email"].values
