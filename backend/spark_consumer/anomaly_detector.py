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
cleaned up). Each alert stream fans out to TWO sinks:
  - console (for local debugging)
  - a "security_alerts" Kafka topic, consumed by the web dashboard
    (see ../backend/server.py) over a WebSocket for live viewing.

Run with (match the package version to your Spark install -- see the
NoSuchMethodError troubleshooting notes in project chat history if you
hit a version mismatch):

    spark-submit \
        --packages org.apache.spark:spark-sql-kafka-0-10_2.13:4.1.2 \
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
ALERTS_TOPIC = "security_alerts"          # <-- new: consumed by the web dashboard
CHECKPOINT_ROOT = "/tmp/spark-checkpoints/anomaly-detector"

LOGIN_ENDPOINT = "/login"

IP_WINDOW_DURATION = "2 minutes"
IP_WINDOW_SLIDE = "30 seconds"
DISTINCT_IP_THRESHOLD = 2

FAILED_LOGIN_STATUSES = ["LOGIN_FAILED"]
LOGIN_WINDOW_DURATION = "2 minutes"
LOGIN_WINDOW_SLIDE = "30 seconds"
FAILED_LOGIN_THRESHOLD = 6

WATERMARK_DELAY = "10 minutes"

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
    .option("failOnDataLoss", "false")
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
    .withColumn("event_time", F.to_timestamp("timestamp"))
    .withWatermark("event_time", WATERMARK_DELAY)
)

login_events_df = parsed_df.filter(F.col("endpoint") == LOGIN_ENDPOINT)


def to_kafka_alert_stream(df, query_name: str):
    transformed = (
        df
        .withColumn("alert_id", F.sha2(F.concat_ws("|", F.col("alert_type"), F.col("user_id"),
                     F.col("window_start").cast("string"), F.col("window_end").cast("string")), 256))
        .withColumn("detected_at", F.current_timestamp())
        .select(F.col("user_id").alias("key"), F.to_json(F.struct("*")).alias("value"))
    )

    # TEMP debug sink — remove once confirmed
    transformed.writeStream.format("console").outputMode("update") \
        .option("truncate", "false") \
        .queryName(f"{query_name}_debug_console") \
        .option("checkpointLocation", f"{CHECKPOINT_ROOT}/{query_name}_debug_console") \
        .start()

    return (
        transformed
        .writeStream
        .format("kafka")
        .option("kafka.bootstrap.servers", KAFKA_BOOTSTRAP_SERVERS)
        .option("topic", ALERTS_TOPIC)
        .option("checkpointLocation", f"{CHECKPOINT_ROOT}/{query_name}_kafka_sink")
        .outputMode("update")
        .queryName(f"{query_name}_to_kafka")
        .start()
    )


# --------------------------------------------------------------------------
# 2. Impossible-travel / multi-IP detection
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

multi_ip_console_query = (
    multi_ip_df.writeStream
    .format("console")
    .outputMode("update")
    .option("truncate", "false")
    .queryName("multi_ip_alerts_console")
    .option("checkpointLocation", f"{CHECKPOINT_ROOT}/multi_ip_console")
    .start()
)

multi_ip_kafka_query = to_kafka_alert_stream(multi_ip_df, "multi_ip")

# --------------------------------------------------------------------------
# 3. Brute-force login detection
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

brute_force_console_query = (
    brute_force_df.writeStream
    .format("console")
    .outputMode("update")
    .option("truncate", "false")
    .queryName("brute_force_alerts_console")
    .option("checkpointLocation", f"{CHECKPOINT_ROOT}/brute_force_console")
    .start()
)

brute_force_kafka_query = to_kafka_alert_stream(brute_force_df, "brute_force")

# --------------------------------------------------------------------------
# Keep all streaming queries alive
# --------------------------------------------------------------------------
spark.streams.awaitAnyTermination()