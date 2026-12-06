# Lab: infected WordPress tree (simulated, inert)

A minimal WordPress-shaped directory used to demo and test `wphunter locate`.
Every "malicious" file here is a **simulation** of judol kit behaviour: domains use
the reserved `.test` TLD and nothing is executed by wphunter (it only reads files).

| File | What it simulates |
|---|---|
| `wp-content/mu-plugins/wp-cache-helper.php` | IP-verified Googlebot cloaking + remote payload (Sucuri, Jan 2026 pattern) |
| `wp-content/themes/twentytwentyfour/functions.php` | Injected search-referrer redirect for mobile visitors |
| `wp-content/uploads/2024/03/thumb.php` | Obfuscated loader in uploads/ |
| `.htaccess` | Server-level referrer + UA cloaking rewrite |
| `dump.sql` | Hidden gambling links stored in a widget option |
| `wp-content/plugins/seo-booster/` | **Benign** SEO plugin that reads the UA (false-positive control) |
