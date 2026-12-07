"""Strict offline models that preserve parsed evidence and generate JSON Schema."""

from datetime import date
from decimal import Decimal
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Annotated, Literal

from pydantic import (
    AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, RootModel,
    ValidationError, field_validator, model_validator,
)
from pydantic.json_schema import models_json_schema

from records import canonical_bytes
from .common import InputFailure, SECRET_PATTERNS, finding, parse_json


def _integer_literal(value):
    # Literal[1] otherwise accepts True and 1.0 even with strict=True.
    if type(value) is not int:
        raise ValueError("Expected an integer, not a boolean, float, or string")
    return value


def _boolean_literal(value):
    if type(value) is not bool:
        raise ValueError("Expected a JSON boolean, not a number or string")
    return value


def _iso_date(value):
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Expected a real ISO calendar date in YYYY-MM-DD format") from exc
    return value


def _relative_path(value):
    # Purely lexical: validating evidence must not open referenced files.
    for part in value.split("/"):
        if part in {"", ".", ".."} or part.endswith((".", " ")):
            raise ValueError("Expected a relative path without empty, dot, or traversal components")
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} or (
            stem.startswith(("COM", "LPT")) and stem[3:] in "123456789¹²³" and len(stem) == 4
        ):
            raise ValueError("Windows device names are not allowed in paths")
        if any(fnmatchcase(part.lower(), pattern) for pattern in SECRET_PATTERNS):
            raise ValueError("Secret paths are outside the audit scope")
    return value


def _unique(values):
    if len(values) != len(set(values)):
        raise ValueError("List entries must be unique")
    return values


def _secret_component_pattern():
    # SECRET_PATTERNS use only literals and '*'. Use portable ASCII case pairs,
    # not inline regex flags or Python's fnmatch.translate (not ECMA-262).
    import re
    alternatives = []
    for glob in SECRET_PATTERNS:
        alternatives.append("".join(
            "[^/]*" if char == "*" else f"[{char.lower()}{char.upper()}]"
            if char.isascii() and char.isalpha() else re.escape(char)
            for char in glob
        ))
    return r"(?:^|/)(?:" + "|".join(alternatives) + r")(?:/|$)"


PATH_EXPORT_RESTRICTIONS = {
    "allOf": [
        {"not": {"pattern": r"[. ](?:/|$)"}},
        {"not": {"pattern": (
            r"(?:^|/)(?:[cC][oO][nN]|[pP][rR][nN]|[aA][uU][xX]|[nN][uU][lL]|"
            r"[cC][oO][nN][iI][nN]\$|[cC][oO][nN][oO][uU][tT]\$|"
            r"[cC][oO][mM][1-9\u00b9\u00b2\u00b3]|[lL][pP][tT][1-9\u00b9\u00b2\u00b3])"
            r" *(?:\.[^/]*|/|$)"
        )}},
        {"not": {"pattern": _secret_component_pattern()}},
    ],
    "x-runtime-only-rules": [{
        "id": "path-component-policy",
        "enforced_by": "audit_ext.schema._relative_path",
        "rule": "Full component/device/secret checks, including Python Unicode case conversion; exported patterns cover ASCII casing only."
    }],
}
TREE_WIDTHS = (64, 32, 16, 8, 4, 2, 1)


def _tree_levels_schema(schema):
    # Export positional widths without turning strict runtime JSON lists into tuples.
    level = schema.pop("items")
    schema["prefixItems"] = [dict(level, minItems=width, maxItems=width) for width in TREE_WIDTHS]
    schema["items"] = False


def _bounded_decimal(lower=None, upper=None, exclusive=False, allow_nan=True):
    def validate(value):
        if value == "nan" and allow_nan:
            return value
        number = Decimal(value)
        if not number.is_finite():
            raise ValueError("Expected a finite decimal string")
        if lower is not None and (number <= lower if exclusive else number < lower):
            raise ValueError(f"Decimal value must be {'greater than' if exclusive else 'at least'} {lower}")
        if upper is not None and (number >= upper if exclusive else number > upper):
            raise ValueError(f"Decimal value must be {'less than' if exclusive else 'at most'} {upper}")
        return value
    return validate


Text = Annotated[str, Field(strict=True, min_length=1)]
NonnegativeInt = Annotated[int, Field(strict=True, ge=0)]
PositiveInt = Annotated[int, Field(strict=True, ge=1)]
FrozenCount = Annotated[Literal[64], BeforeValidator(_integer_literal)]
FrozenDepth = Annotated[Literal[6], BeforeValidator(_integer_literal)]
SuccessStatus = Annotated[Literal[1], BeforeValidator(_integer_literal)]
SepoliaChain = Annotated[Literal[11155111], BeforeValidator(_integer_literal)]
TrueBoolean = Annotated[Literal[True], BeforeValidator(_boolean_literal)]
LeafIndex = Annotated[int, Field(strict=True, ge=0, lt=64)]
Sha256 = Annotated[str, Field(strict=True, pattern=r"^[0-9a-f]{64}$")]
EthereumHash = Annotated[str, Field(strict=True, pattern=r"^0x[0-9a-fA-F]{64}$")]
Address = Annotated[str, Field(strict=True, pattern=r"^0x[0-9a-fA-F]{40}$")]
ISODate = Annotated[
    str, Field(strict=True, pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", json_schema_extra={
        "format": "date",
        "x-runtime-only-rules": [{
            "id": "real-calendar-date",
            "enforced_by": "audit_ext.schema._iso_date",
            "rule": "Must be a real YYYY-MM-DD calendar date, with year 0001 through 9999; format may be annotation-only in JSON Schema consumers.",
        }],
    }),
    AfterValidator(_iso_date),
]
SafePath = Annotated[
    str, Field(strict=True, pattern=r'^[^/\\:*?"<>|\x00-\x1f]+(?:/[^/\\:*?"<>|\x00-\x1f]+)*$',
               json_schema_extra=PATH_EXPORT_RESTRICTIONS),
    AfterValidator(_relative_path),
]
Identifier = Annotated[
    str, Field(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", json_schema_extra=PATH_EXPORT_RESTRICTIONS),
    AfterValidator(_relative_path),
]
Names = Annotated[list[Text], Field(min_length=1, json_schema_extra={"uniqueItems": True}), AfterValidator(_unique)]
Paths = Annotated[list[SafePath], Field(min_length=1, json_schema_extra={"uniqueItems": True}), AfterValidator(_unique)]
# Some JSON Schema regex consumers let '$' match before a final newline.
# Reject line breaks explicitly in the export as well as via runtime patterns.
Metric = Annotated[str, Field(
    strict=True, pattern=r"^(?:nan|-?(?:0|[1-9][0-9]*)\.[0-9]{6})$",
    json_schema_extra={"allOf": [{"not": {"pattern": r"[\r\n]"}}]},
)]
NonnegativeMetric = Annotated[
    Metric, Field(pattern=r"^(?:nan|-0\.000000|(?:0|[1-9][0-9]*)\.[0-9]{6})$"),
    AfterValidator(_bounded_decimal(lower=0)),
]
ReturnMetric = Annotated[
    Metric, Field(pattern=r"^(?:nan|(?:0|[1-9][0-9]*)\.[0-9]{6}|-0\.[0-9]{6}|-1\.000000)$"),
    AfterValidator(_bounded_decimal(lower=-1)),
]
DrawdownMetric = Annotated[
    Metric, Field(pattern=r"^(?:nan|0\.000000|-0\.[0-9]{6}|-1\.000000)$"),
    AfterValidator(_bounded_decimal(lower=-1, upper=0)),
]
CashMetric = Annotated[
    Metric, Field(pattern=r"^(?:nan|-0\.000000|0\.[0-9]{6}|1\.000000)$"),
    AfterValidator(_bounded_decimal(lower=0, upper=1)),
]
Cost = Annotated[
    str, Field(strict=True, pattern=r"^(?:-0\.0000|(?:0|[1-9][0-9]*)\.[0-9]{4})$",
               json_schema_extra={"allOf": [{"not": {"pattern": r"[\r\n]"}}]}),
    AfterValidator(_bounded_decimal(lower=0, allow_nan=False)),
]
Threshold = Annotated[
    Metric, Field(pattern=r"^0\.[0-9]{6}$", json_schema_extra={"not": {"const": "0.000000"}}),
    AfterValidator(_bounded_decimal(0, 1, exclusive=True, allow_nan=False)),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", loc_by_alias=True)


class Environment(StrictModel):
    python: Text = Field(description="Python version reported by the record generator.")
    numpy: Text = Field(description="Installed NumPy distribution version.")
    pandas: Text = Field(description="Installed pandas distribution version.")


class DateSpan(StrictModel):
    start: ISODate = Field(description="Inclusive start date, as a real ISO YYYY-MM-DD date.")
    end: ISODate = Field(description="Inclusive end date, as a real ISO YYYY-MM-DD date; not before start.")

    @model_validator(mode="after")
    def ordered_dates(self):
        if self.start > self.end:
            raise ValueError("Start date must not be after end date")
        return self


class EvaluationWindow(DateSpan):
    role: Text = Field(description="Declared purpose of this evaluation window; not restricted to frozen window names.")
    first_session: ISODate = Field(description="First observed session inside the inclusive evaluation window.")
    last_session: ISODate = Field(description="Last observed session, not before first_session and within the window.")

    @model_validator(mode="after")
    def session_bounds(self):
        if not self.start <= self.first_session <= self.last_session <= self.end:
            raise ValueError("Session dates must be ordered and inside the evaluation window")
        return self


class Evaluation(StrictModel):
    primary_window: Text = Field(description="Name of an entry in windows used for the primary daily artifact.")
    windows: Annotated[dict[Text, EvaluationWindow], Field(min_length=1)] = Field(
        description="Nonempty mapping of arbitrary window names to dated evaluation windows."
    )

    @model_validator(mode="after")
    def primary_exists(self):
        if self.primary_window not in self.windows:
            raise ValueError("primary_window must name an entry in windows")
        return self


class Panel(DateSpan):
    columns: Names = Field(description="Ordered unique price-panel asset labels; any nonempty panel size is allowed.")
    rows: PositiveInt = Field(description="Number of price-panel sessions; at least one.")


class DataFingerprint(StrictModel):
    tickers: Names = Field(description="Ordered unique ticker labels used to select input data.")
    files: Paths = Field(description="Ordered unique safe relative data paths; no traversal, absolute paths, secrets, or Windows devices.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 of the labeled raw data file bytes.")
    hash_input: Literal["raw file bytes, labeled by filename, in ticker order"] = Field(
        description="Exact data fingerprint framing and order contract."
    )


class CodeFingerprint(StrictModel):
    files: Paths = Field(description="Ordered unique safe relative code paths; no traversal, absolute paths, secrets, or Windows devices.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 of the labeled raw code file bytes.")
    hash_input: Literal["raw file bytes, labeled by relative path with forward slashes"] = Field(
        description="Exact code fingerprint framing contract."
    )


class Execution(StrictModel):
    signal: Literal["close_t"] = Field(description="Signals are formed at the current session close.")
    trade: Literal["close_t_plus_execution_lag"] = Field(description="Orders execute at the close after the declared execution lag.")
    new_position_return_start: Literal["next_session_after_trade"] = Field(description="New holdings earn returns beginning in the next session.")
    cash_daily_return: Literal["0.000000"] = Field(description="Cash earns zero daily return, represented with six decimals.")
    stop_loss: Literal[
        "post_cost_close_drawdown; liquidate_next_close; fixed_cash_cooldown; reenter_next_close; reset_peak_on_reentry"
    ] = Field(description="Exact timing and peak-reset contract of the optional stop-loss overlay.")


class StopLoss(StrictModel):
    threshold: Threshold = Field(description="Finite six-place drawdown threshold strictly between zero and one.")
    cooldown_sessions: PositiveInt = Field(description="Number of full cash-cooldown sessions; at least one.")


class BuyAndHoldParams(StrictModel):
    asset: Literal["SPY"] = Field(description="SPY benchmark asset corresponding to the supported buy_and_hold_SPY strategy.")
    rebalance: Literal["inception"] = Field(description="Buy once at inception rather than rebalance monthly.")


class EqualWeightParams(StrictModel):
    rebalance: Literal["month_end"] = Field(description="Rebalance on the month-end signal schedule.")
    weight: Literal["1/N"] = Field(description="Equal target allocation across all panel assets.")
    n_assets: PositiveInt = Field(description="Number of panel assets; not restricted to the frozen six-ETF panel.")


class MomentumParams(StrictModel):
    lookback: PositiveInt = Field(description="Momentum formation lookback in sessions; at least one.")
    skip: NonnegativeInt = Field(description="Recent sessions excluded from the momentum formation period.")
    rebalance: Literal["month_end"] = Field(description="Rebalance on the month-end signal schedule.")
    long_only: TrueBoolean = Field(description="Must be the JSON boolean true; numeric one is not accepted.")
    weight_if_positive: Literal["1/n"] = Field(description="Allocation per asset with positive momentum; otherwise held as cash.")
    n_assets: PositiveInt = Field(description="Number of panel assets; not restricted to six.")


class InverseVolatilityParams(StrictModel):
    vol_window: Annotated[int, Field(strict=True, ge=2)] = Field(description="Volatility estimation window in sessions; at least two.")
    vol: Literal["std of daily simple returns, ddof=1"] = Field(description="Sample standard-deviation convention used to estimate volatility.")
    rebalance: Literal["month_end"] = Field(description="Rebalance on the month-end signal schedule.")
    weight: Literal["normalized 1/sigma"] = Field(description="Weights proportional to inverse volatility, normalized to sum to one.")
    n_assets: PositiveInt = Field(description="Number of panel assets; not restricted to six.")


class Performance(StrictModel):
    total_return: ReturnMetric = Field(description="Six-place total return, at least -1, or historical 'nan'; signed zero is preserved.")
    cagr: ReturnMetric = Field(description="Six-place annualized compound return, at least -1, or historical 'nan'.")
    volatility: NonnegativeMetric = Field(description="Nonnegative six-place annualized volatility, or historical 'nan'.")
    sharpe: Metric = Field(description="Six-place Sharpe ratio, or historical 'nan'; signed zero is valid.")
    max_drawdown: DrawdownMetric = Field(description="Six-place maximum drawdown in [-1, 0], or historical 'nan'.")
    max_drawdown_date: ISODate = Field(description="Real ISO date of the maximum drawdown trough.")
    annual_turnover: NonnegativeMetric = Field(description="Nonnegative six-place annualized turnover, or historical 'nan'.")
    avg_cash: CashMetric = Field(description="Six-place average cash fraction in [0, 1], or historical 'nan'.")
    n_days: PositiveInt = Field(description="Number of sessions evaluated; at least one.")
    n_rebalances: NonnegativeInt = Field(description="Count of scheduled rebalances in the evaluation window.")
    n_stop_losses: NonnegativeInt = Field(description="Count of stop-loss liquidations in the evaluation window.")
    n_reentries: NonnegativeInt = Field(description="Count of post-cooldown reentries in the evaluation window.")
    calmar: Metric = Field(description="Six-place CAGR-to-drawdown ratio, or historical 'nan'.")

    @model_validator(mode="after")
    def event_counts(self):
        if any(getattr(self, name) > self.n_days for name in ("n_rebalances", "n_stop_losses", "n_reentries")):
            raise ValueError("Each event count must be at most n_days")
        return self


class Artifact(DateSpan):
    path: SafePath = Field(description="Safe project-relative CSV path, excluding traversal, absolute paths, secrets, and Windows device names.")
    scope: Literal["primary_window", "full_price_panel"] = Field(description="Whether this CSV covers the primary evaluation window or the full price panel.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 of the exact CSV bytes.")
    rows: PositiveInt = Field(description="Number of CSV data rows, excluding the header.")
    columns: Names = Field(description="Ordered unique CSV column labels, including Date and the asset-specific columns.")
    format: Literal["csv; utf-8; LF; YYYY-MM-DD; floats 10 d.p.; NAV rebased before first row"] = Field(
        description="Exact CSV encoding, precision, date, and NAV-rebasing contract."
    )


class RecordFields(StrictModel):
    schema_version: Literal["msbd5017.backtest_run.v3"] = Field(alias="schema", description="Supported backtest-run record schema version.")
    canonical: Literal["sha256(utf-8 json; sort_keys; separators comma-colon; metrics 6 d.p. strings)"] = Field(
        description="Formal compact canonical JSON commitment contract."
    )
    run_id: Identifier = Field(description="Safe run filename identifier, with no separators, traversal, or Windows device names.")
    cost_bps: Cost = Field(description="Nonnegative finite one-way cost in basis points as a four-place string; signed zero is valid.")
    execution_lag: NonnegativeInt = Field(description="Signal-to-trade lag in sessions; must be one when stop_loss is enabled.")
    stop_loss: StopLoss | None = Field(description="Required nullable stop-loss overlay configuration.")
    execution: Execution = Field(description="Exact execution and cash-return conventions.")
    trading_days: PositiveInt = Field(description="Sessions per year used for annualization; not fixed to the frozen value.")
    evaluation: Evaluation = Field(description="Primary evaluation window and arbitrarily named dated windows.")
    panel: Panel = Field(description="Price-panel shape and dates, without frozen asset-count or date assumptions.")
    data: DataFingerprint = Field(description="Ordered data-file fingerprint declaration.")
    code: CodeFingerprint = Field(description="Ordered source-code fingerprint declaration.")
    environment: Environment = Field(description="Recorded Python and scientific-library versions.")
    metrics: Annotated[dict[Text, Performance], Field(min_length=1)] = Field(description="One strict performance object for each declared evaluation window.")
    artifacts: Annotated[list[Artifact], Field(min_length=2, max_length=2)] = Field(description="Two CSV artifacts: exactly one primary-window daily file and one full-panel log.")

    @field_validator("artifacts")
    @classmethod
    def artifact_scopes(cls, values):
        if {item.scope for item in values} != {"primary_window", "full_price_panel"}:
            raise ValueError("Artifacts must contain one primary_window and one full_price_panel entry")
        if len({item.path for item in values}) != len(values):
            raise ValueError("Artifact paths must be unique")
        return values

    @model_validator(mode="after")
    def record_shape(self):
        if self.metrics.keys() != self.evaluation.windows.keys():
            raise ValueError("Metric window names must match evaluation window names")
        if self.stop_loss is not None and self.execution_lag != 1:
            raise ValueError("Stop-loss execution requires execution_lag equal to one")
        for name, metrics in self.metrics.items():
            window = self.evaluation.windows[name]
            if not window.start <= metrics.max_drawdown_date <= window.end:
                raise ValueError("Maximum drawdown dates must be inside their evaluation windows")
        if hasattr(self, "params") and hasattr(self.params, "n_assets") and self.params.n_assets != len(self.panel.columns):
            raise ValueError("params.n_assets must match the number of panel columns")
        return self


class BuyAndHoldRecord(RecordFields):
    strategy: Literal["buy_and_hold_SPY"] = Field(description="Buy-and-hold SPY benchmark strategy discriminator.")
    params: BuyAndHoldParams = Field(description="Required parameters for the buy-and-hold benchmark.")


class EqualWeightRecord(RecordFields):
    strategy: Literal["equal_weight_monthly"] = Field(description="Monthly equal-weight strategy discriminator.")
    params: EqualWeightParams = Field(description="Required parameters for the monthly equal-weight strategy.")


class MomentumRecord(RecordFields):
    strategy: Literal["tsmom_12m"] = Field(description="Time-series momentum strategy discriminator.")
    params: MomentumParams = Field(description="Required parameters for the momentum strategy; lookback and skip may vary.")


class InverseVolatilityRecord(RecordFields):
    strategy: Literal["inverse_volatility"] = Field(description="Inverse-volatility strategy discriminator.")
    params: InverseVolatilityParams = Field(description="Required parameters for the inverse-volatility strategy.")


class Record(RootModel[Annotated[
    BuyAndHoldRecord | EqualWeightRecord | MomentumRecord | InverseVolatilityRecord,
    Field(discriminator="strategy"),
]]):
    """A strict v3 record selected by strategy, with matching strict parameter fields."""

    model_config = ConfigDict(strict=True)


class FileDigest(StrictModel):
    path: SafePath = Field(description="Safe project-relative file path; no traversal, absolute paths, secrets, or Windows devices.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 of the referenced file bytes.")


class ManifestEntry(StrictModel):
    run_id: Identifier = Field(description="Safe unique run identifier committed by this manifest entry.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 of the canonical run record bytes.")
    daily_csv_sha256: Sha256 = Field(description="Lowercase SHA-256 of the primary-window daily CSV.")
    logs_csv_sha256: Sha256 = Field(description="Lowercase SHA-256 of the full-panel log CSV.")
    code_fingerprint_sha256: Sha256 = Field(description="Code fingerprint copied from this run record.")
    data_fingerprint_sha256: Sha256 = Field(description="Data fingerprint copied from this run record.")
    environment: Environment = Field(description="Runtime versions copied from this run record.")


class Manifest(StrictModel):
    schema_version: Literal["msbd5017.experiment_manifest.v1"] = Field(alias="schema", description="Supported experiment-manifest schema version.")
    record_schema: Literal["msbd5017.backtest_run.v3"] = Field(description="Schema version required for committed run records.")
    code_fingerprint_sha256: Sha256 = Field(description="Shared lowercase code fingerprint of the frozen record batch.")
    data_fingerprint_sha256: Sha256 = Field(description="Shared lowercase data fingerprint of the frozen record batch.")
    environment: Environment = Field(description="Shared recorded runtime versions of the frozen batch.")
    n_records: FrozenCount = Field(description="Frozen batch size: exactly the integer 64, not a float or boolean.")
    records: Annotated[list[ManifestEntry], Field(min_length=64, max_length=64)] = Field(description="Exactly 64 record commitments in manifest order, with unique run identifiers.")
    summary: FileDigest = Field(description="Summary CSV path and byte digest.")
    generator: FileDigest = Field(description="Manifest generator path and byte digest.")

    @field_validator("records")
    @classmethod
    def unique_runs(cls, values):
        _unique([item.run_id for item in values])
        return values


class MerkleLeaf(StrictModel):
    index: LeafIndex = Field(description="Zero-based position in the frozen 64-leaf tree, from 0 through 63.")
    run_id: Identifier = Field(description="Safe identifier of the record represented by this leaf.")
    sha256: Sha256 = Field(description="Lowercase SHA-256 leaf digest of the record bytes.")


class Tree(StrictModel):
    schema_version: Literal["msbd5017.merkle_tree.v1"] = Field(alias="schema", description="Supported Merkle-tree schema version.")
    label: Literal["msbd5017.merkle.v1"] = Field(description="Declared label of the frozen Merkle commitment.")
    source_manifest_sha256: Sha256 = Field(description="Lowercase SHA-256 of the source manifest bytes.")
    hash: Literal["sha256(left || right), leaves in manifest order, no sorting"] = Field(description="Exact ordered binary-tree hashing convention.")
    leaf_count: FrozenCount = Field(description="Exactly 64 leaves in the frozen tree.")
    depth: FrozenDepth = Field(description="Exactly six sibling steps from any leaf to the root.")
    leaves: Annotated[list[MerkleLeaf], Field(min_length=64, max_length=64)] = Field(description="Exactly 64 unique leaves in consecutive index order.")
    levels: Annotated[list[list[Sha256]], Field(min_length=7, max_length=7, json_schema_extra=_tree_levels_schema)] = Field(description="Seven leaf-to-root hash levels with widths 64, 32, 16, 8, 4, 2, and 1.")
    root: Sha256 = Field(description="Declared lowercase Merkle root; cryptographic recomputation is a separate relation check.")
    generator_sha256: Sha256 = Field(description="Lowercase SHA-256 of the tree generator source bytes.")

    @field_validator("leaves")
    @classmethod
    def leaf_shape(cls, values):
        if [leaf.index for leaf in values] != list(range(64)):
            raise ValueError("Leaves must have consecutive indices from 0 through 63 in list order")
        _unique([leaf.run_id for leaf in values])
        return values

    @field_validator("levels")
    @classmethod
    def level_shape(cls, values):
        if [len(level) for level in values] != list(TREE_WIDTHS):
            raise ValueError("Tree level widths must be 64, 32, 16, 8, 4, 2, and 1")
        return values


class Proof(StrictModel):
    schema_version: Literal["msbd5017.merkle_proof.v1"] = Field(alias="schema", description="Supported Merkle inclusion-proof schema version.")
    run_id: Identifier = Field(description="Safe identifier of the record whose inclusion is claimed.")
    leaf: Sha256 = Field(description="Lowercase SHA-256 of the claimed record leaf.")
    index: LeafIndex = Field(description="Leaf position from 0 through 63; its bits determine ordered sibling hashing.")
    proof: Annotated[list[Sha256], Field(min_length=6, max_length=6)] = Field(description="Exactly six lowercase sibling digests, ordered from the leaf toward the root.")
    root: Sha256 = Field(description="Claimed lowercase Merkle root; inclusion is checked separately.")


class CalldataReceipt(StrictModel):
    schema_version: Literal["msbd5017.manifest_anchor_receipt.v1"] = Field(alias="schema", description="Supported manifest calldata-anchor receipt schema version.")
    manifest: SafePath = Field(description="Safe relative manifest path, excluding traversal, absolute paths, secrets, and Windows devices.")
    chain_id: SepoliaChain = Field(description="Sepolia chain identifier 11155111 required by the calldata anchor generator.")
    sender: Address = Field(alias="from", description="0x-prefixed sender address, allowing lowercase or checksum casing.")
    tx: EthereumHash = Field(description="0x-prefixed 32-byte transaction hash.")
    digest: Sha256 = Field(description="Unprefixed lowercase manifest digest committed in transaction calldata.")
    block_number: NonnegativeInt = Field(description="Confirmed transaction block height.")
    block_hash: EthereumHash = Field(description="0x-prefixed 32-byte confirmed block hash.")
    block_timestamp: NonnegativeInt = Field(description="Confirmed block Unix timestamp in seconds.")
    gas_used: PositiveInt = Field(description="Positive transaction gas consumption.")
    effective_gas_price_wei: NonnegativeInt = Field(description="Effective gas price in wei, represented as an integer.")
    status: SuccessStatus = Field(description="Successful receipt status: exactly integer 1, never boolean true.")


class TransactionSummary(StrictModel):
    tx: EthereumHash = Field(description="0x-prefixed 32-byte transaction hash.")
    block_number: NonnegativeInt = Field(description="Block height containing the transaction.")
    gas_used: PositiveInt = Field(description="Positive transaction gas consumption.")


class DeploymentFields(StrictModel):
    chain_id: PositiveInt = Field(description="Positive target chain identifier; deployment generators also support non-Sepolia targets.")
    address: Address = Field(description="0x-prefixed deployed registry address, allowing lowercase or checksum casing.")
    deployer: Address = Field(description="0x-prefixed deployer account address.")
    deploy: TransactionSummary = Field(description="Deployment transaction summary.")
    registration: TransactionSummary = Field(alias="register", description="Commitment registration transaction summary.")
    block_timestamp: NonnegativeInt | None = Field(description="Required registration block Unix timestamp, or null when the generator could not retrieve the block.")

    @model_validator(mode="after")
    def registration_order(self):
        if self.registration.block_number < self.deploy.block_number:
            raise ValueError("Registration block must not precede the deployment block")
        if self.registration.tx.lower() == self.deploy.tx.lower():
            raise ValueError("Deployment and registration transaction hashes must differ ignoring case")
        return self


class DigestReceipt(DeploymentFields):
    schema_version: Literal["msbd5017.registry_deployment.v1"] = Field(alias="schema", description="Supported digest-registry deployment schema version.")
    contract: Literal["DigestRegistry"] = Field(description="Deployed contract type.")
    digest: Sha256 = Field(description="Unprefixed lowercase SHA-256 manifest commitment.")
    label: Literal["msbd5017.manifest.v1"] = Field(description="Registration label used by the digest deployment generator.")


class MerkleReceipt(DeploymentFields):
    schema_version: Literal["msbd5017.merkle_deployment.v1"] = Field(alias="schema", description="Supported Merkle-registry deployment schema version.")
    contract: Literal["MerkleRegistry"] = Field(description="Deployed contract type.")
    root: Sha256 = Field(description="Unprefixed lowercase registered Merkle root.")
    leaf_count: FrozenCount = Field(description="Exactly 64 leaves in the frozen registered batch.")
    depth: FrozenDepth = Field(description="Exactly six proof steps for the frozen batch.")
    source_manifest_sha256: Sha256 = Field(description="Lowercase SHA-256 of the source manifest.")
    label: Literal["msbd5017.merkle.v1"] = Field(description="Registration label used by the Merkle deployment generator.")


MODELS = {
    "record": Record,
    "manifest": Manifest,
    "tree": Tree,
    "proof": Proof,
    "calldata_receipt": CalldataReceipt,
    "digest_receipt": DigestReceipt,
    "merkle_receipt": MerkleReceipt,
}


def export_schema() -> dict:
    """Return Draft 2020-12 definitions and public kind references from Pydantic."""
    refs, document = models_json_schema(
        [(model, "validation") for model in MODELS.values()], by_alias=True,
        ref_template="#/$defs/{model}",
    )
    kinds = {kind: refs[(model, "validation")] for kind, model in MODELS.items()}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "MSBD5017 offline audit document schemas",
        "description": "Generated from strict Pydantic models. Exported restrictions are not a complete runtime or filesystem-safety contract; x-runtime-only-rules identify additional checks.",
        "$defs": document["$defs"],
        "kinds": kinds,
        "anyOf": list(kinds.values()),
        "x-runtime-only-rules": [
            {
                "id": "strict-json-input",
                "enforced_by": "audit_ext.common.parse_json and strict Pydantic models",
                "rule": "Reject duplicate JSON keys and nonstandard number literals; integer fields reject floats even when mathematically integral, and never coerce strings or booleans.",
            },
            {
                "id": "filesystem-path-safety",
                "enforced_by": "audit_ext.common.safe_path",
                "phase": "filesystem-access-elsewhere",
                "rule": "Referenced paths require link/junction rejection and resolved-root containment checks elsewhere; schema validation is lexical and does not open referenced files.",
            },
            {
                "id": "decimal-bounds",
                "enforced_by": "audit_ext.schema._bounded_decimal",
                "rule": "Decimal comparisons remain authoritative runtime checks. Exported patterns encode the current fixed-precision lexical bounds, not general numeric comparisons on strings. Legacy 'nan' is allowed only for metrics; signed zero is preserved except for the strictly positive threshold.",
                "bounds": {
                    "NonnegativeMetric": {"minimum": "0", "allow_nan": True},
                    "ReturnMetric": {"minimum": "-1", "allow_nan": True},
                    "DrawdownMetric": {"minimum": "-1", "maximum": "0", "allow_nan": True},
                    "CashMetric": {"minimum": "0", "maximum": "1", "allow_nan": True},
                    "Cost": {"minimum": "0", "allow_nan": False},
                    "Threshold": {"exclusiveMinimum": "0", "exclusiveMaximum": "1", "allow_nan": False},
                },
            },
            {
                "id": "date-span-order",
                "enforced_by": "audit_ext.schema.DateSpan.ordered_dates",
                "rule": "Date spans require start <= end.",
            },
            {
                "id": "evaluation-session-bounds",
                "enforced_by": "audit_ext.schema.EvaluationWindow.session_bounds",
                "rule": "Require start <= first_session <= last_session <= end.",
            },
            {
                "id": "primary-window-exists",
                "enforced_by": "audit_ext.schema.Evaluation.primary_exists",
                "rule": "primary_window must name an entry in windows.",
            },
            {
                "id": "record-relationships",
                "enforced_by": "audit_ext.schema.RecordFields.record_shape",
                "rule": "metrics and evaluation.windows keys must match; stop_loss requires execution_lag == 1; each max_drawdown_date lies within its named evaluation window; params.n_assets, when present, equals len(panel.columns).",
            },
            {
                "id": "performance-event-counts",
                "enforced_by": "audit_ext.schema.Performance.event_counts",
                "rule": "Each of n_rebalances, n_stop_losses and n_reentries is <= n_days; their sum is not constrained.",
            },
            {
                "id": "artifact-relationships",
                "enforced_by": "audit_ext.schema.RecordFields.artifact_scopes",
                "rule": "Require one artifact of each scope and distinct artifact paths; scalar uniqueItems does not express uniqueness by object property.",
            },
            {
                "id": "manifest-run-uniqueness",
                "enforced_by": "audit_ext.schema.Manifest.unique_runs",
                "rule": "records[*].run_id must be unique, not merely the complete entry objects.",
            },
            {
                "id": "tree-leaf-order-and-uniqueness",
                "enforced_by": "audit_ext.schema.Tree.leaf_shape",
                "rule": "Leaf indices must equal their consecutive list positions 0 through 63; leaves[*].run_id must be unique. Hash recomputation is a separate relation check.",
            },
            {
                "id": "deployment-registration-order",
                "models": ["DigestReceipt", "MerkleReceipt"],
                "enforced_by": "audit_ext.schema.DeploymentFields.registration_order",
                "rule": "register.block_number >= deploy.block_number (same block allowed); register.tx and deploy.tx must differ case-insensitively.",
            },
        ],
    }


def _error_path(location, kind):
    # A discriminated union prefixes errors with its branch tag, not a JSON key.
    if kind == "record" and location and location[0] in {
        "buy_and_hold_SPY", "equal_weight_monthly", "tsmom_12m", "inverse_volatility",
    }:
        location = location[1:]
    path = "$"
    for part in location:
        if isinstance(part, int):
            path += f"[{part}]"
        elif str(part).isidentifier():
            path += f".{part}"
        else:
            # JSON-quoted keys make unusual window names unambiguous.
            import json
            path += f"[{json.dumps(str(part), ensure_ascii=True)}]"
    return path


def validate_document(path: Path, kind: str) -> tuple[dict | None, list[dict]]:
    """Return original parsed evidence on structural success, including noncanonical evidence."""
    if kind not in MODELS:
        return None, [finding("structure", path, "$", "error", "UNKNOWN_DOCUMENT_KIND", message=f"Unknown document kind: {kind}")]
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        return None, [finding("structure", path, "$", "fail", "FILE_MISSING", message="Required document file is missing")]
    except OSError as exc:
        return None, [finding("structure", path, "$", "error", "FILE_READ_ERROR", message=str(exc))]
    try:
        raw = parse_json(blob)
    except InputFailure as exc:
        return None, [finding("serialization", path, "$", "fail", exc.code, message=str(exc))]
    try:
        MODELS[kind].model_validate(raw, strict=True)
    except ValidationError as exc:
        return None, [
            finding(
                "structure", path, _error_path(error["loc"], kind), "fail", "SCHEMA_VALIDATION_FAILED",
                message=error["msg"], model_error=error["type"],
            )
            for error in exc.errors(include_url=False, include_context=False, include_input=False)
        ]
    rows = [finding("structure", path, "$", "pass", "SCHEMA_VALID", message="Document satisfies the strict Pydantic model")]
    if kind in {"record", "manifest"}:
        canonical = blob == canonical_bytes(raw)
        rows.append(finding(
            "serialization", path, "$", "pass" if canonical else "fail",
            "CANONICAL_JSON" if canonical else "NONCANONICAL_JSON",
            message="Bytes match the compact canonical contract" if canonical else "Bytes do not match records.canonical_bytes(original document)",
        ))
    else:
        rows.append(finding(
            "serialization", path, "$", "pass", "JSON_VALID_NO_CANONICAL_CONTRACT",
            message="Valid duplicate-free JSON; this document kind has no canonical byte-format contract",
        ))
    return raw, rows
