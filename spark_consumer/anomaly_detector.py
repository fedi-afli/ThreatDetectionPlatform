"""
Spark Structured Streaming anomaly detector for the Kafka topic "Security_logs".

Payload shape (one JSON object per Kafka message value):
{
  "timestamp": "2026-07-06T09:37:11.606082+00:00",
  "user_id": "user60",
  "ip": "67.193.78.211",
  "endpoint": "/api/bookings",
  "status": "API_REQUEST"
}

Detects two anomaly patterns in near-real-time:

1. IMPOSSIBLE LOCATION / MULTI-IP  -> same user_id seen from more than one
   distinct IP inside a short rolling time window (classic "impossible
   travel" / account-sharing / bot signature).

2. BRUTE FORCE LOGIN               -> same user_id racking up more than
   N failed-login events inside a short rolling time window.

Both detections are implemented as separate streaming aggregations with
watermarking (so late/out-of-order events are handled and state gets
cleaned up), and both write their alerts to the console. Swap the
"console" sink for Kafka/Delta/JDBC/etc. once you're happy with the logic.

Run with (match the package version to your Spark install):

    spark-submit \
        --packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.1 \
        anomaly_detector.py
"""

from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import StructType, StructField, StringType

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
KAFKA_BOOTSTRAP_SERVERS = "localhost:9092"
KAFKA_TOPIC = "Security_logs"

# Both injected attacks (brute_force and impossible_travel) exclusively hit
# the /login endpoint using a foreign (non-home) public IP, so both checks
# below are scoped to LOGIN_ENDPOINT only. This deliberately EXCLUDES
# /api/admin traffic, which uses a shared private VPN CIDR chosen at random
# per-request regardless of user -- including it would falsely look like
# every admin user is "multi-IP" on every request.
LOGIN_ENDPOINT = "/login"

# Multi-IP / impossible-travel detection
# Real users mostly log in from their own 1-2 "home" public IPs; the
# impossible_travel attack switches to several distinct foreign public IPs
# in a short burst -- so a real geo-distance/IP-reputation check could be
# layered on top of this later since these are genuine public IPs.
IP_WINDOW_DURATION = "2 minutes"      # rolling window size
IP_WINDOW_SLIDE = "30 seconds"        # how often the window advances
DISTINCT_IP_THRESHOLD = 2             # alert if >= this many distinct IPs for one user in the window

# Brute-force detection
# Matches the simulator: a burst of LOGIN_FAILED events against one account
# from ONE foreign IP. attacks.brute_force.min_attempts = 6 (bursts of 6-20).
FAILED_LOGIN_STATUSES = ["LOGIN_FAILED"]
LOGIN_WINDOW_DURATION = "2 minutes"   # short window since attack bursts happen fast at 10 events/sec
LOGIN_WINDOW_SLIDE = "30 seconds"
FAILED_LOGIN_THRESHOLD = 6            # matches attacks.brute_force.min_attempts

WATERMARK_DELAY = "10 minutes"        # how late an event is allowed to arrive

# --------------------------------------------------------------------------
# Spark session
# --------------------------------------------------------------------------
spark = (
    SparkSession.builder
    .appName("SecurityLogsAnomalyDetector")
    .config(
        "spark.jars.packages",
        "org.apache.spark:spark-sql-kafka-0-10_2.13:4.1.2",
    )
    .getOrCreate()
)
spark.sparkContext.setLogLevel("WARN")

# --------------------------------------------------------------------------
# 1. Read raw stream from Kafka
# --------------------------------------------------------------------------
raw_df = (
    spark.readStream
    .format("kafka")
    .option("kafka.bootstrap.servers", KAFKA_BOOTSTRAP_SERVERS)
    .option("subscribe", KAFKA_TOPIC)
    .option("startingOffsets", "latest")
    .load()
)

log_schema = StructType([
    StructField("timestamp", StringType(), True),
    StructField("user_id", StringType(), True),
    StructField("ip", StringType(), True),
    StructField("endpoint", StringType(), True),
    StructField("status", StringType(), True),
])

parsed_df = (
    raw_df
    .selectExpr("CAST(value AS STRING) AS json_value")
    .select(F.from_json("json_value", log_schema).alias("data"))
    .select("data.*")
    # ISO-8601 with offset -> proper timestamp type
    .withColumn("event_time", F.to_timestamp("timestamp"))
    .withWatermark("event_time", WATERMARK_DELAY)
)

# Both detections only care about /login activity (see comment above) --
# filter once and reuse.
login_events_df = parsed_df.filter(F.col("endpoint") == LOGIN_ENDPOINT)

# --------------------------------------------------------------------------
# 2. Impossible-travel / multi-IP detection
#    Same user_id, multiple distinct IPs inside a rolling window
# --------------------------------------------------------------------------
multi_ip_df = (
    login_events_df
    .groupBy(
        F.window("event_time", IP_WINDOW_DURATION, IP_WINDOW_SLIDE),
        "user_id",
    )
    .agg(
        F.collect_set("ip").alias("distinct_ips"),
        F.count("*").alias("request_count"),
    )
    .withColumn("distinct_ip_count", F.size("distinct_ips"))
    .filter(F.col("distinct_ip_count") >= DISTINCT_IP_THRESHOLD)
    .select(
        F.col("window.start").alias("window_start"),
        F.col("window.end").alias("window_end"),
        "user_id",
        "distinct_ip_count",
        "distinct_ips",
        "request_count",
        F.lit("MULTI_IP_ANOMALY").alias("alert_type"),
    )
)

multi_ip_query = (
    multi_ip_df.writeStream
    .format("console")
    .outputMode("update")
    .option("truncate", "false")
    .queryName("multi_ip_alerts")
    .start()
)

# --------------------------------------------------------------------------
# 3. Brute-force login detection
#    Same user_id, many failed logins inside a rolling window
# --------------------------------------------------------------------------
failed_logins_df = login_events_df.filter(
    F.col("status").isin(FAILED_LOGIN_STATUSES)
)

brute_force_df = (
    failed_logins_df
    .groupBy(
        F.window("event_time", LOGIN_WINDOW_DURATION, LOGIN_WINDOW_SLIDE),
        "user_id",
    )
    .agg(
        F.count("*").alias("failed_attempts"),
        F.collect_set("ip").alias("source_ips"),
    )
    .filter(F.col("failed_attempts") >= FAILED_LOGIN_THRESHOLD)
    .select(
        F.col("window.start").alias("window_start"),
        F.col("window.end").alias("window_end"),
        "user_id",
        "failed_attempts",
        "source_ips",
        F.lit("BRUTE_FORCE_ANOMALY").alias("alert_type"),
    )
)

brute_force_query = (
    brute_force_df.writeStream
    .format("console")
    .outputMode("update")
    .option("truncate", "false")
    .queryName("brute_force_alerts")
    .start()
)

# --------------------------------------------------------------------------
# Keep both streaming queries alive
# --------------------------------------------------------------------------
spark.streams.awaitAnyTermination()