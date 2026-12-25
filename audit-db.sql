-- audit-db.sql - audit konfigurasi, akun, dan objek tersimpan MySQL/MariaDB. Hanya SELECT/SHOW.
-- Jalankan:  mysql -u root -p --table --force < audit-db.sql > audit-db.txt

SELECT '1. Pengaturan server' AS bagian;
-- general_log_file / slow_query_log_file yang berakhiran .php = teknik menanam webshell.
-- secure_file_priv kosong = MySQL boleh menulis file ke mana saja. init_connect / init_file seharusnya kosong.
SHOW GLOBAL VARIABLES WHERE Variable_name IN
  ('version','secure_file_priv','general_log','general_log_file','slow_query_log','slow_query_log_file',
   'init_connect','init_file','local_infile','event_scheduler','plugin_dir','bind_address');

SELECT '2. Akun dengan hak berbahaya' AS bagian;
SELECT GRANTEE, GROUP_CONCAT(PRIVILEGE_TYPE ORDER BY PRIVILEGE_TYPE SEPARATOR ', ') AS hak
FROM information_schema.USER_PRIVILEGES
WHERE PRIVILEGE_TYPE IN ('FILE','SUPER','PROCESS','CREATE USER','SHUTDOWN','SYSTEM_USER')
GROUP BY GRANTEE;

SELECT '3. Akun yang bisa masuk dari mana saja' AS bagian;
SELECT user, host FROM mysql.user WHERE host = '%' OR host LIKE '%\%%' OR user = '';

SELECT '4. Fungsi UDF (sys_exec / sys_eval = backdoor)' AS bagian;
SELECT * FROM mysql.func;

SELECT '5. Trigger' AS bagian;
SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_MANIPULATION, EVENT_OBJECT_TABLE, DEFINER, CREATED,
       LEFT(ACTION_STATEMENT, 300) AS isi
FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA NOT IN ('sys','mysql');

SELECT '6. Event terjadwal' AS bagian;
SELECT EVENT_SCHEMA, EVENT_NAME, STATUS, DEFINER, CREATED, LAST_EXECUTED, LEFT(EVENT_DEFINITION, 300) AS isi
FROM information_schema.EVENTS;

SELECT '7. Procedure dan function' AS bagian;
SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, DEFINER, CREATED, LAST_ALTERED, LEFT(ROUTINE_DEFINITION, 300) AS isi
FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA NOT IN ('sys','mysql');

SELECT '8. Tabel akun aplikasi (periksa manual: ada admin yang tidak dikenal?)' AS bagian;
SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_ROWS, CREATE_TIME, UPDATE_TIME
FROM information_schema.TABLES
WHERE TABLE_SCHEMA NOT IN ('mysql','sys','information_schema','performance_schema')
  AND (TABLE_NAME LIKE '%user%' OR TABLE_NAME LIKE '%admin%' OR TABLE_NAME LIKE '%akun%'
       OR TABLE_NAME LIKE '%pengguna%' OR TABLE_NAME LIKE '%login%' OR TABLE_NAME LIKE '%role%');
