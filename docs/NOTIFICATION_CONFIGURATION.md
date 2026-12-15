# Notification configuration

The dashboard backend reads the standard validated AutoRecon YAML settings. Use its optional `--config` to select a file, or the existing `AUTORECON_CONFIG` path. Setting-specific environment variables override YAML. The application configuration loader also accepts explicit in-process overrides above environment and YAML.

| YAML key | Environment variable | Default | Range |
| --- | --- | --- | --- |
| `notification_rejection_percent` | `AUTORECON_NOTIFICATION_REJECTION_PERCENT` | 25 | 1–100 percent |
| `notification_duplicate_count` | `AUTORECON_NOTIFICATION_DUPLICATE_COUNT` | 1 | 1–100,000 records |
| `notification_approval_days` | `AUTORECON_NOTIFICATION_APPROVAL_DAYS` | 7 | 1–90 days |
| `notification_refresh_seconds` | `AUTORECON_NOTIFICATION_REFRESH_SECONDS` | 60 | 15–300 seconds |

The monitoring settings require integer limits. They do not accept YAML booleans or nonintegral numbers. Restart the dashboard API after editing the settings. The read endpoint sends only the validated refresh interval, never the settings file path or environment.
