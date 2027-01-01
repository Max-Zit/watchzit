-- A backup collector stands in for a device's own collector. Devices whose
-- collector was switched off or deleted kept their backup, which went on
-- running their checks beside the console.
UPDATE devices SET collector_backup_id = NULL WHERE collector_id IS NULL AND collector_backup_id IS NOT NULL;
