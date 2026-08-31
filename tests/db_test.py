from collectors.live.process_collector import collect_live_processes
from normalization.normalizer import normalize
from database.database import insert_artifacts

processes = collect_live_processes(host="DFIR-VM")
normalized = normalize(processes)
insert_artifacts(normalized)