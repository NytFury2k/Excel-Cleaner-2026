"""Pure cleaning engine — no Flask, no DB. Fully unit-tested in tests/.

Pipeline:
  read file -> detect column types -> apply rules + validate each cell
  -> drop / flag invalid rows -> fuzzy deduplicate (keep most complete)
  -> write cleaned file + error report
"""
import re
from datetime import datetime

import pandas as pd
from rapidfuzz import fuzz

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^\+?[\d\s\-()]{7,15}$")
URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
DATE_FORMATS = ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y", "%d-%m-%Y", "%Y/%m/%d", "%d.%m.%Y")


def _is_email(v):
    return bool(EMAIL_RE.match(str(v).strip()))


def _is_phone(v):
    s = re.sub(r"[\s\-()]", "", str(v).strip())
    return bool(re.match(r"^\+?\d{7,15}$", s))


def _is_url(v):
    return bool(URL_RE.match(str(v).strip()))


def _parse_date(v):
    s = str(v).strip()
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


def detect_column_type(series):
    """Infer a column's type from its non-empty values (majority vote)."""
    vals = [v for v in series.dropna().astype(str).str.strip() if v != ""]
    if not vals:
        return "text"
    sample = vals[:200]
    checks = {
        "email": sum(_is_email(v) for v in sample),
        "phone": sum(_is_phone(v) for v in sample),
        "url": sum(_is_url(v) for v in sample),
        "date": sum(_parse_date(v) is not None for v in sample),
        "numeric": sum(str(v).replace(".", "", 1).replace("-", "", 1).isdigit() for v in sample),
    }
    best, score = max(checks.items(), key=lambda kv: kv[1])
    return best if score / len(sample) >= 0.5 else "text"


def detect_types(df):
    return {col: detect_column_type(df[col]) for col in df.columns}


def validate_cell(value, col_type):
    """Return an error string, or None if the value is valid / empty."""
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None
    s = str(value).strip()
    if s == "":
        return None
    if col_type == "email" and not _is_email(s):
        return "invalid email"
    if col_type == "phone" and not _is_phone(s):
        return "invalid phone"
    if col_type == "url" and not _is_url(s):
        return "invalid url"
    if col_type == "date" and _parse_date(s) is None:
        return "invalid date"
    if col_type == "numeric":
        try:
            float(s.replace(",", ""))
        except ValueError:
            return "invalid number"
    return None


def _completeness(row):
    """Number of non-empty cells — the record to keep in a duplicate group."""
    return sum(1 for v in row if v is not None and not pd.isna(v) and str(v).strip() != "")


def fuzzy_deduplicate(df, key_columns, threshold=90):
    """Drop near-duplicate rows on the key columns, keeping the most complete.

    Returns (deduped_df, n_removed). Exact duplicates are removed first.
    """
    if df.empty or not key_columns:
        return df, 0
    df = df.drop_duplicates().reset_index(drop=True)
    keys = df[key_columns].fillna("").astype(str).agg(" | ".join, axis=1).str.lower().str.strip()
    keep = []
    removed = 0
    for i, key in enumerate(keys):
        duplicate = False
        for j in keep:
            if fuzz.ratio(key, keys[j]) >= threshold:
                # Keep the more complete of the two records.
                if _completeness(df.iloc[i]) > _completeness(df.iloc[j]):
                    keep.remove(j)
                    keep.append(i)
                    removed += 1
                else:
                    removed += 1
                duplicate = True
                break
        if not duplicate:
            keep.append(i)
    return df.iloc[sorted(keep)].reset_index(drop=True), removed


def clean_dataframe(df, rules=None, dedup_columns=None, dedup_threshold=90):
    """Clean a DataFrame.

    rules: {column: {"type": str, "required": bool, "lower": bool}}
    Returns (cleaned_df, errors, stats).
    errors: [{row, column, value, error}] — row is the 1-based source row
    (header = row 1, first data row = row 2).
    """
    df = df.copy()
    rules = rules or {}
    types = detect_types(df)
    for col, rule in rules.items():
        if col in types and rule.get("type"):
            types[col] = rule["type"]

    errors = []
    # Normalise text cells: strip whitespace, optionally lowercase emails.
    for col in df.columns:
        # Strip strings only — leave NaN / numbers untouched (no "nan" strings).
        # (pandas 2.x string columns have dtype "str", not "object", so check values.)
        if any(isinstance(v, str) for v in df[col]):
            df[col] = df[col].apply(lambda v: v.strip() if isinstance(v, str) else v)
            df[col] = df[col].replace({"": pd.NA})
        if types.get(col) == "email":
            df[col] = df[col].apply(
                lambda v: str(v).lower().strip() if v is not None and not pd.isna(v) else v
            )

    invalid_rows = set()
    for ridx, (_, row) in enumerate(df.iterrows()):
        for col in df.columns:
            err = validate_cell(row[col], types.get(col, "text"))
            if err:
                errors.append(
                    {"row": ridx + 2, "column": col, "value": str(row[col]), "error": err}
                )
                invalid_rows.add(ridx)
            if rules.get(col, {}).get("required") and (
                row[col] is None or pd.isna(row[col]) or str(row[col]).strip() == ""
            ):
                errors.append(
                    {"row": ridx + 2, "column": col, "value": "", "error": "required value missing"}
                )
                invalid_rows.add(ridx)

    cleaned = df.drop(index=list(invalid_rows)).reset_index(drop=True)
    dedup_removed = 0
    if dedup_columns:
        cleaned, dedup_removed = fuzzy_deduplicate(
            cleaned, [c for c in dedup_columns if c in cleaned.columns], dedup_threshold
        )

    stats = {
        "rows_in": int(len(df)),
        "rows_out": int(len(cleaned)),
        "rows_removed_invalid": int(len(invalid_rows)),
        "rows_removed_duplicates": int(dedup_removed),
        "errors": len(errors),
        "column_types": types,
    }
    return cleaned, errors, stats


def read_input(path):
    if str(path).lower().endswith((".xlsx", ".xls")):
        return pd.read_excel(path)
    return pd.read_csv(path)


def write_output(df, path):
    if str(path).lower().endswith((".xlsx", ".xls")):
        df.to_excel(path, index=False)
    else:
        df.to_csv(path, index=False)
