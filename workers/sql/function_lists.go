package main

import "strings"

// SQL built-ins and denied functions mirrored from FunctionRules.java.
var postgresDenied = strings.Fields(`
pg_terminate_backend pg_cancel_backend pg_reload_conf pg_rotate_logfile pg_promote pg_switch_wal pg_create_restore_point
pg_backup_start pg_backup_stop pg_start_backup pg_stop_backup pg_*replication_slot* pg_replication_origin_* pg_logical_*
pg_advisory_* pg_try_advisory_* set_config pg_notify pg_read_file pg_read_binary_file pg_ls_*
pg_stat_file pg_stat_reset* pg_file_* lo_* dblink* cursor_to_xml* table_to_xml*
schema_to_xml* database_to_xml* pg_log_backend_memory_contexts pg_wal_replay_* pg_import_system_collations query_to_xml* ts_stat
ts_rewrite crosstab crosstab2 crosstab3 crosstab4 connectby xpath_table
brin_summarize_* brin_desummarize_range gin_clean_pending_list pg_restore_*_stats pg_clear_*_stats
`)

var postgresBuiltins = strings.Fields(`
avg count sum min max string_agg array_agg
bool_and bool_or every json_agg jsonb_agg json_object_agg jsonb_object_agg
bit_and bit_or bit_xor stddev stddev_pop stddev_samp variance
var_pop var_samp percentile_cont percentile_disc mode corr covar_pop
covar_samp regr_avgx regr_avgy regr_count regr_intercept regr_r2 regr_slope
regr_sxx regr_sxy regr_syy range_agg range_intersect_agg any_value row_number
rank dense_rank percent_rank cume_dist ntile lag lead
first_value last_value nth_value abs cbrt ceil ceiling
degrees div exp factorial floor gcd lcm
ln log log10 mod pi power radians
round scale sign sqrt trunc width_bucket random
random_normal acos asin atan atan2 cos cot
sin tan acosd asind atand atan2d cosd
cotd sind tand sinh cosh tanh asinh
acosh atanh min_scale trim_scale erf erfc ascii
bit_length btrim char_length character_length chr concat concat_ws
convert convert_from convert_to decode encode format initcap
left length lower lpad ltrim md5 normalize
octet_length overlay position quote_ident quote_literal quote_nullable regexp_count
regexp_instr regexp_like regexp_match regexp_matches regexp_replace regexp_split_to_array regexp_split_to_table
regexp_substr repeat replace reverse right rpad rtrim
split_part starts_with string_to_array string_to_table strpos substr substring
to_ascii to_hex translate trim unistr upper sha224
sha256 sha384 sha512 get_bit get_byte set_bit set_byte
bit_count casefold text uuid_extract_timestamp uuid_extract_version age clock_timestamp
date_add date_bin date_part date_subtract date_trunc extract isfinite
justify_days justify_hours justify_interval make_date make_interval make_time make_timestamp
make_timestamptz now statement_timestamp timeofday transaction_timestamp to_char to_date
to_number to_timestamp timezone pg_sleep pg_sleep_for pg_sleep_until json_array_length
jsonb_array_length json_build_array jsonb_build_array json_build_object jsonb_build_object json_each jsonb_each
json_each_text jsonb_each_text json_extract_path jsonb_extract_path json_extract_path_text jsonb_extract_path_text json_object_keys
jsonb_object_keys json_populate_record jsonb_populate_record json_populate_recordset jsonb_populate_recordset json_to_record jsonb_to_record
json_to_recordset jsonb_to_recordset json_array_elements jsonb_array_elements json_array_elements_text jsonb_array_elements_text json_typeof
jsonb_typeof json_strip_nulls jsonb_strip_nulls jsonb_set jsonb_set_lax jsonb_insert jsonb_pretty
jsonb_path_query jsonb_path_exists jsonb_path_match jsonb_path_query_array jsonb_path_query_first to_json to_jsonb
row_to_json array_to_json json_object jsonb_object json_scalar json_serialize array_append
array_cat array_dims array_fill array_length array_lower array_ndims array_position
array_positions array_prepend array_remove array_replace array_sample array_shuffle array_to_string
array_upper cardinality trim_array unnest generate_series generate_subscripts lower_inc
upper_inc lower_inf upper_inf isempty range_merge int4range int8range
numrange tsrange tstzrange daterange coalesce nullif greatest
least pg_typeof format_type gen_random_uuid version current_database current_schema
current_schemas current_setting pg_size_pretty pg_size_bytes pg_relation_size pg_total_relation_size pg_table_size
pg_indexes_size pg_database_size obj_description col_description shobj_description pg_get_viewdef pg_get_constraintdef
pg_get_indexdef pg_get_expr pg_get_functiondef pg_get_triggerdef pg_get_userbyid pg_get_serial_sequence has_table_privilege
has_column_privilege has_schema_privilege has_database_privilege has_function_privilege has_sequence_privilege pg_has_role to_regclass
to_regtype to_regproc to_regrole to_regnamespace pg_is_in_recovery pg_postmaster_start_time pg_conf_load_time
pg_backend_pid inet_client_addr inet_server_addr host hostmask netmask network
masklen abbrev broadcast family inet_merge inet_same_family set_masklen
nextval currval setval lastval to_tsvector to_tsquery plainto_tsquery
phraseto_tsquery websearch_to_tsquery ts_rank ts_rank_cd ts_headline setweight strip
numnode querytree array_to_tsvector tsvector_to_array ts_delete ts_filter
`)

var mysqlDenied = strings.Fields(`
get_lock release_lock release_all_locks load_file benchmark sys_exec sys_eval
master_pos_wait source_pos_wait wait_for_executed_gtid_set wait_until_sql_thread_after_gtids master_gtid_wait
`)

var mysqlBuiltins = strings.Fields(`
avg bit_and bit_or bit_xor count group_concat json_arrayagg
json_objectagg max min std stddev stddev_pop stddev_samp
sum var_pop var_samp variance any_value grouping cume_dist
dense_rank first_value lag last_value lead nth_value ntile
percent_rank rank row_number median percentile_cont percentile_disc ascii
bin bit_length char char_length character_length concat concat_ws
elt export_set field find_in_set format from_base64 hex
insert instr lcase left length locate lower
lpad ltrim make_set mid oct octet_length ord
position quote regexp_instr regexp_like regexp_replace regexp_substr repeat
replace reverse right rpad rtrim soundex space
strcmp substr substring substring_index to_base64 trim ucase
unhex upper weight_string char_length natural_sort_key sformat to_char
length_b lengthb chr nvl nvl2 decode decode_oracle
instr lpad rpad abs acos asin atan
atan2 ceil ceiling conv cos cot crc32
degrees exp floor ln log log10 log2
mod pi pow power radians rand round
sign sin sqrt tan truncate format_bytes format_pico_time
adddate addtime convert_tz curdate current_date current_time current_timestamp
curtime date date_add date_format date_sub datediff day
dayname dayofmonth dayofweek dayofyear extract from_days from_unixtime
get_format hour last_day localtime localtimestamp makedate maketime
microsecond minute month monthname now period_add period_diff
quarter sec_to_time second str_to_date subdate subtime sysdate
time time_format time_to_sec timediff timestamp timestampadd timestampdiff
to_days to_seconds unix_timestamp utc_date utc_time utc_timestamp week
weekday weekofyear year yearweek sleep add_months months_between
if ifnull nullif coalesce greatest least isnull
interval cast convert binary json_array json_array_append json_array_insert
json_contains json_contains_path json_depth json_extract json_insert json_keys json_length
json_merge json_merge_patch json_merge_preserve json_object json_overlaps json_pretty json_quote
json_remove json_replace json_schema_valid json_schema_validation_report json_search json_set json_storage_free
json_storage_size json_table json_type json_unquote json_valid json_value json_detailed
json_compact json_loose json_exists json_query json_equals json_normalize json_array_intersect
json_object_filter_keys json_object_to_array md5 sha sha1 sha2 uuid
uuid_short uuid_to_bin bin_to_uuid is_uuid random_bytes compress uncompress
uncompressed_length inet_aton inet_ntoa inet6_aton inet6_ntoa is_ipv4 is_ipv4_compat
is_ipv4_mapped is_ipv6 database schema user current_user session_user
system_user version connection_id found_rows row_count last_insert_id charset
collation coercibility icu_version roles_graphml current_role is_free_lock is_used_lock
name_const values default statement_digest statement_digest_text
`)
var sqlserverBuiltins = strings.Fields(`
avg checksum_agg count count_big grouping grouping_id max
min stdev stdevp sum var varp string_agg
row_number rank dense_rank ntile cume_dist first_value last_value
lag lead percent_rank percentile_cont percentile_disc ascii char
charindex concat concat_ws datalength difference format left
len lower ltrim nchar patindex quotename replace
replicate reverse right rtrim soundex space str
string_escape string_split stuff substring translate trim unicode
upper abs acos asin atan atn2 ceiling
cos cot degrees exp floor log log10
pi power radians round sign sin sqrt
square tan cast convert try_cast try_convert parse
try_parse choose coalesce iif isnull nullif greatest
least isnumeric isdate dateadd datediff datediff_big datefromparts
datename datepart datetrunc datetime2fromparts datetimefromparts datetimeoffsetfromparts day
eomonth getdate getutcdate month smalldatetimefromparts switchoffset sysdatetime
sysdatetimeoffset sysutcdatetime timefromparts todatetimeoffset year isjson json_value
json_query json_modify json_path_exists json_object json_array openjson binary_checksum
checksum hashbytes newid db_id db_name schema_id schema_name
object_id object_name object_schema_name col_length col_name type_id type_name
user_id user_name suser_id suser_sname original_login session_context serverproperty
databasepropertyex objectproperty objectpropertyex has_perms_by_name is_member is_rolemember is_srvrolemember
host_name app_name scope_identity ident_current ident_incr ident_seed
`)

var oracleBuiltins = strings.Fields(`
abs acos asin atan atan2 bitand ceil
cos cosh exp floor ln log mod
nanvl power remainder round sign sin sinh
sqrt tan tanh trunc width_bucket ascii asciistr
chr concat initcap instr instrb instrc instr2
instr4 length lengthb lengthc length2 length4 lower
lpad ltrim nchr nls_initcap nls_lower nls_upper nlssort
regexp_count regexp_instr regexp_replace regexp_substr replace rpad rtrim
soundex substr substrb substrc substr2 substr4 translate
trim unistr upper add_months current_date current_timestamp dbtimezone
extract from_tz last_day localtimestamp months_between new_time next_day
numtodsinterval numtoyminterval sessiontimezone sysdate systimestamp sys_extract_utc to_char
to_date to_dsinterval to_number to_timestamp to_timestamp_tz to_yminterval to_binary_double
to_binary_float to_clob to_nchar to_nclob cast convert hextoraw
rawtohex rawtonhex rowidtochar chartorowid coalesce decode greatest
least nvl nvl2 nullif avg count max
min sum median listagg stddev stddev_pop stddev_samp
variance var_pop var_samp corr covar_pop covar_samp grouping
grouping_id group_id dense_rank rank row_number percent_rank cume_dist
ntile lag lead first_value last_value nth_value percentile_cont
percentile_disc ratio_to_report regr_slope regr_intercept regr_count regr_r2 regr_avgx
regr_avgy regr_sxx regr_syy regr_sxy json_array json_arrayagg json_object
json_objectagg json_value json_query json_serialize json_exists json_table standard_hash
ora_hash sys_context userenv uid user vsize dump
sys_connect_by_path lnnvl
`)
