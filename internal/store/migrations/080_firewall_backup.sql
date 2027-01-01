-- Configuration backups of pfSense and OPNsense.
ALTER TABLE device_backup DROP CONSTRAINT device_backup_method_check;
ALTER TABLE device_backup ADD CONSTRAINT device_backup_method_check
    CHECK (method IN ('mikrotik', 'cisco', 'fortigate', 'pfsense', 'opnsense', 'command'));

-- The unit of an OID or JSON value that was changed after the check was made.
UPDATE series s SET unit = COALESCE(c.params->>'unit', '')
    FROM checks c WHERE c.id = s.check_id AND s.metric = 'value' AND c.type IN ('snmp_oid', 'jsonapi')
    AND s.unit <> COALESCE(c.params->>'unit', '');
