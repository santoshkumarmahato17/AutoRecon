# Notification lifecycle

Use the notification ID shown in the details panel or CLI list. A scoped operation requires the recorded assessment owner's UUID and explicit acknowledgement. Global notification actions require explicit local operator acknowledgement.

    autorecon notifications list --scope-db assessment.sqlite3 --authorized
    autorecon notifications list --scope-db assessment.sqlite3 --assessment-id ASSESSMENT_UUID --operator-id OPERATOR_UUID --authorized
    autorecon notifications status NOTIFICATION_ID --scope-db assessment.sqlite3 --operator-id OPERATOR_UUID --authorized
    autorecon notifications review NOTIFICATION_ID --scope-db assessment.sqlite3 --operator-id OPERATOR_UUID --authorized
    autorecon notifications resolve NOTIFICATION_ID --scope-db assessment.sqlite3 --operator-id OPERATOR_UUID --authorized

The CLI records New → Reviewed → Resolved as append-only journal audit entries. An approval becomes Expired at its recorded deadline. Expiry supersedes an earlier manual status. The CLI cannot review or resolve expired notifications. A change never writes to the assessment database. Older or no-longer-generated identifiers may fall outside the action window, even when their lifecycle audit entries remain retained.
