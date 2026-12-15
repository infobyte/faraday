 * [FIX] Speed up deep pages of the vulnerability list and filter endpoints by loading only the ids of the requested page first. #8678
 * [FIX] The agents filter no longer lets users filter, group or order by the dispatcher id of pending agents. #8708
 * [MOD] Update dependencies with known vulnerabilities, limit request bodies to `max_content_length_mb` (1 GB by default) and restrict which image formats are decoded for attachments and report logos. #8653
 * [FIX] Only a joined agent can report the run status of an execution, and only for its own executors. #8707
