import ipaddress
import pandas as pd
from io import StringIO
from airflow.providers.common.sql.operators.sql import SQLExecuteQueryOperator
from airflow.providers.http.operators.http import HttpOperator
from airflow.providers.standard.operators.python import PythonOperator
from airflow.sdk import DAG


def _read_csv_from_xcom(task_instance, task_ids, names=None):
    raw_content = task_instance.xcom_pull(key="return_value", task_ids=task_ids)
    if raw_content is None:
        raise ValueError(f"No content returned by tasks {task_ids}")

    if isinstance(raw_content, list):
        csv_text = "\n".join(raw_content)
    else:
        csv_text = str(raw_content)

    return pd.read_csv(StringIO(csv_text), names=names)


def _ip_to_int(value):
    if pd.isna(value):
        return None
    try:
        return int(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _sql_literal(value):
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return "NULL"

    if isinstance(value, (int, float)):
        return str(value)

    return "'" + str(value).replace("'", "''") + "'"


def _build_dimension_sql(enriched_df):
    dimension_specs = [
        ("country_code", "country_code", "dim_country"),
        ("Request_Type", "request_type", "dim_request_type"),
        ("Protocol", "protocol", "dim_protocol"),
        ("Status", "status", "dim_status"),
        ("Intrusion", "intrusion", "dim_intrusion"),
        ("Scan_Type", "scan_type", "dim_scan_type"),
    ]

    statements = []
    for source_column, target_column, table_name in dimension_specs:
        unique_values = sorted(enriched_df[source_column].dropna().astype(str).unique().tolist())
        if not unique_values:
            continue

        values_sql = ", ".join(_sql_literal(value) for value in unique_values)
        statements.append(
            f"INSERT INTO {table_name} ({target_column}) VALUES {values_sql} "
            f"ON CONFLICT ({target_column}) DO NOTHING;"
        )

    return "\n".join(statements) if statements else "SELECT 1;"


def _build_fact_sql(enriched_df):
    if enriched_df.empty:
        return "SELECT 1;"

    rows = []
    for _, row in enriched_df.iterrows():
        row_values = [
            _sql_literal(str(row["Source_IP"])) if pd.notna(row["Source_IP"]) else "NULL",
            _sql_literal(str(row["Destination_IP"])) if pd.notna(row["Destination_IP"]) else "NULL",
            _sql_literal(int(row["Port"])) if pd.notna(row["Port"]) else "NULL",
            _sql_literal(str(row["Request_Type"])) if pd.notna(row["Request_Type"]) else "NULL",
            _sql_literal(str(row["Protocol"])) if pd.notna(row["Protocol"]) else "NULL",
            _sql_literal(int(row["Payload_Size"])) if pd.notna(row["Payload_Size"]) else "NULL",
            _sql_literal(str(row["User_Agent"])) if pd.notna(row["User_Agent"]) else "NULL",
            _sql_literal(str(row["Status"])) if pd.notna(row["Status"]) else "NULL",
            _sql_literal(str(row["Intrusion"])) if pd.notna(row["Intrusion"]) else "NULL",
            _sql_literal(str(row["Scan_Type"])) if pd.notna(row["Scan_Type"]) else "NULL",
            _sql_literal(str(row["country_code"])) if pd.notna(row["country_code"]) else "NULL",
        ]
        rows.append("(" + ", ".join(row_values) + ")")

    return (
        "INSERT INTO fact_intrusion_events ("
        "source_ip, destination_ip, port, request_type, protocol, payload_size, user_agent, status, "
        "intrusion, scan_type, country_code) "
        f"VALUES\n{',\n'.join(rows)};"
    )


def filter_ipv4(task_instance):
    df = _read_csv_from_xcom(
        task_instance,
        ["extract_dbip"],
        names=["ip_start_range", "ip_end_range", "country_code"],
    )
    filtered = df.copy()
    filtered = filtered[
        filtered["ip_start_range"].astype(str).str.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
    ].copy()
    print(f"Before filter: {len(df)} rows, After filter: {len(filtered)} rows")
    return filtered


def filter_public_logs(task_instance):
    df = _read_csv_from_xcom(task_instance, ["extract_pub_log"])
    filtered = df[
        ["Source_IP", "Destination_IP", "Port", "Request_Type", "Protocol", "Payload_Size", "User_Agent", "Status", "Intrusion", "Scan_Type"]
    ].copy()
    print(f"Public logs after projection: {len(filtered)} rows")
    return filtered


def map_ip_country(task_instance):
    dbip_df = task_instance.xcom_pull(task_ids="filter_ipv4")
    public_df = task_instance.xcom_pull(task_ids="filter_public_logs")

    if dbip_df is None or public_df is None:
        raise ValueError("Missing upstream DataFrames for IP country mapping")

    dbip_df = dbip_df.copy()
    dbip_df["ip_start_int"] = dbip_df["ip_start_range"].apply(_ip_to_int)
    dbip_df["ip_end_int"] = dbip_df["ip_end_range"].apply(_ip_to_int)
    dbip_df = dbip_df.dropna(subset=["ip_start_int", "ip_end_int"])

    enriched_df = public_df.copy()
    enriched_df["country_code"] = "UNKNOWN"
    enriched_df["source_ip_int"] = enriched_df["Source_IP"].apply(_ip_to_int)

    def assign_country(ip_int):
        if ip_int is None:
            return "UNKNOWN"

        candidates = dbip_df[
            (dbip_df["ip_start_int"] <= ip_int) & (ip_int <= dbip_df["ip_end_int"])
        ]
        if candidates.empty:
            return "UNKNOWN"
        return candidates.iloc[0]["country_code"]

    enriched_df["country_code"] = enriched_df["source_ip_int"].apply(assign_country)
    enriched_df = enriched_df.drop(columns=["source_ip_int"])

    dimension_sql = _build_dimension_sql(enriched_df)
    fact_sql = _build_fact_sql(enriched_df)

    task_instance.xcom_push(key="dimension_sql", value=dimension_sql)
    task_instance.xcom_push(key="fact_sql", value=fact_sql)
    task_instance.xcom_push(key="row_count", value=int(len(enriched_df)))

    print(f"Mapped {len(enriched_df)} rows to country codes")
    return enriched_df


def finalize_load(task_instance):
    row_count = task_instance.xcom_pull(key="row_count", task_ids="map_ip_country")
    print(f"Loaded {row_count} intrusion events into the warehouse")


with DAG(dag_id="intrusion"):
    extract_dbip = HttpOperator(
        task_id="extract_dbip",
        method="GET",
        endpoint="dbip-country-lite-2026-01.csv",
        http_conn_id="httpdata_apache_intrusion",
    )

    extract_pub_log = HttpOperator(
        task_id="extract_pub_log",
        method="GET",
        endpoint="public_network_logs.csv",
        http_conn_id="httpdata_nginx_intrusion",
    )

    filter_ipv4 = PythonOperator(
        task_id="filter_ipv4",
        python_callable=filter_ipv4,
    )

    filter_public_logs_task = PythonOperator(
        task_id="filter_public_logs",
        python_callable=filter_public_logs,
    )

    map_ip_country = PythonOperator(
        task_id="map_ip_country",
        python_callable=map_ip_country,
    )

    create_tables = SQLExecuteQueryOperator(
        task_id="create_tables",
        conn_id="datawarehouse",
        sql="""
        CREATE TABLE IF NOT EXISTS dim_country (
            country_code TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_request_type (
            request_type TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_protocol (
            protocol TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_status (
            status TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_intrusion (
            intrusion TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS dim_scan_type (
            scan_type TEXT PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS fact_intrusion_events (
            source_ip TEXT,
            destination_ip TEXT,
            port INTEGER,
            request_type TEXT,
            protocol TEXT,
            payload_size INTEGER,
            user_agent TEXT,
            status TEXT,
            intrusion TEXT,
            scan_type TEXT,
            country_code TEXT
        );
        """,
    )

    load_dimensions = SQLExecuteQueryOperator(
        task_id="load_dimensions",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(key='dimension_sql', task_ids='map_ip_country') }}",
    )

    load_fact = SQLExecuteQueryOperator(
        task_id="load_fact",
        conn_id="datawarehouse",
        sql="{{ ti.xcom_pull(key='fact_sql', task_ids='map_ip_country') }}",
    )

    finalize = PythonOperator(
        task_id="load",
        python_callable=finalize_load,
    )

    extract_dbip >> filter_ipv4
    extract_pub_log >> filter_public_logs_task
    [filter_ipv4, filter_public_logs_task] >> map_ip_country >> create_tables >> load_dimensions >> load_fact >> finalize
