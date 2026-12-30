 * [FIX] Importing a report with many vulnerabilities in a single asset no longer exhausts the memory or restarts the import forever, and incomplete imports are reported with a warning. #8767
 * [MOD] Remove the unmaintained Bleach dependency. #8584
 * [FIX] Stop trusting a client-supplied X-Forwarded-For in the audit log. Set `forwarded_for_index = 1` behind the nginx of `faraday-manage generate-nginx-config` to log the client address; the server warns when it finds fewer proxies than configured. #8744
