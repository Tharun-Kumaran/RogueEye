CREATE DATABASE IF NOT EXISTS rogueeye;
USE rogueeye;

CREATE TABLE IF NOT EXISTS access_points (
    id BIGINT NOT NULL AUTO_INCREMENT,
    ssid VARCHAR(32) NOT NULL,
    bssid CHAR(17) NOT NULL,
    channel INT DEFAULT NULL,
    encryption VARCHAR(32) DEFAULT NULL,
    first_seen TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ap_identity (bssid, ssid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS observations (
    id BIGINT NOT NULL AUTO_INCREMENT,
    access_point_id BIGINT NOT NULL,
    rssi INT DEFAULT NULL,
    detection_result VARCHAR(150) DEFAULT NULL,
    observation_source VARCHAR(30) DEFAULT NULL,
    observed_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY access_point_id (access_point_id),
    KEY idx_observed_at (observed_at),
    CONSTRAINT observations_ibfk_1 FOREIGN KEY (access_point_id) REFERENCES access_points (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS detection_events (
    id BIGINT NOT NULL AUTO_INCREMENT,
    observation_id BIGINT NOT NULL,
    event_type VARCHAR(100) DEFAULT NULL,
    severity VARCHAR(30) DEFAULT NULL,
    message VARCHAR(255) DEFAULT NULL,
    created_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY observation_id (observation_id),
    CONSTRAINT detection_events_ibfk_1 FOREIGN KEY (observation_id) REFERENCES observations (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
