import json
import os
import sys
import requests
import time

from dotenv import load_dotenv
from step2_1_data_enricher import create_vulnerability_context, create_attack_pattern_context

# ======================================================================================

def load_object(folder, stix_id):
    path = os.path.join(folder, f"{stix_id}.json")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    for obj in data.get("objects", []):
        if obj.get("id") == stix_id:
            return obj
    return None

# ======================================================================================


def get_attack_pattern_name(attack_pattern_id):
    attack_pattern_directory = '..\\enterprise-attack\\attack-pattern'
    attack_pattern_file = attack_pattern_directory + f"\\{attack_pattern_id}.json"

    with open(attack_pattern_file, "r") as f:
        content = json.load(f)

    for o in content.get("objects"):
        external_references = o.get("external_references")
        for e in external_references:
            if e.get("external_id"):
                attack_pattern_name = e.get("external_id")
                break

    return attack_pattern_name

# ======================================================================================

def dedup(data_components):
    cleaned = {}
    for ap, entries in data_components.items():
        seen, lst = set(), []
        for d in entries:
            key = (d.get("name"), d.get("channel"))
            if key not in seen:
                seen.add(key)
                lst.append(d)
        cleaned[ap] = lst
    return cleaned

def attackPattern_to_dataComponents(attack_pattern_ids):

    data_components = {}

    rel_directory = '..\\enterprise-attack\\relationship'
    analytic_directory = '..\\enterprise-attack\\x-mitre-analytic'
    detection_strategy_directory = '..\\enterprise-attack\\x-mitre-detection-strategy'
    data_component_directory = '..\\enterprise-attack\\x-mitre-data-component'
    i = 1
    for attack_pattern_id in attack_pattern_ids:

        attack_pattern_name = get_attack_pattern_name(attack_pattern_id)

        print("==============================")
        print(f"Analysing {attack_pattern_id}-{attack_pattern_name} ({i}/{len(attack_pattern_ids)})")
        print("==============================")
        i += 1

        found = False

        # Find "detects" relationships with the attack pattern 
        detections_strategies = [] 
        print(f"Going to find \"detects\" relationships. Analysing {len(os.listdir(rel_directory))} files")
        
        for ficheiro in os.scandir(rel_directory): 
            try: 
                with open(ficheiro, "r", encoding="utf-8") as f: 
                    data = json.load(f) 
                    objetos = data.get("objects", []) 
                    for obj in objetos: 
                        if obj.get("type") == "relationship": 
                            rel_type = obj.get("relationship_type", "") 
                            source = obj.get("source_ref") 
                            target = obj.get("target_ref") 
                            # rel_id = obj.get("id") 
                            if rel_type == "detects": 
                                if target == attack_pattern_id: 
                                    print("Found relationship: ", obj.get("id"))
                                    detections_strategies.append(source)
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 
        print(detections_strategies)
        analytics = []
        print(f"Going to find detection strategies. Analysing {len(os.listdir(detection_strategy_directory))} files")
        for ficheiro in os.scandir(detection_strategy_directory): 
            try: 
                with open(ficheiro, "r", encoding="utf-8") as f: 
                    data = json.load(f) 
                    objetos = data.get("objects", []) 
                    for obj in objetos: 
                        if obj.get("type") == "x-mitre-detection-strategy":
                            if obj.get("id") in detections_strategies:
                                analytics_from_ds = obj.get("x_mitre_analytic_refs", [])
                                for analytic_ref in analytics_from_ds:
                                    if analytic_ref not in detections_strategies:
                                        if analytic_ref not in analytics:
                                            analytics.append(analytic_ref)
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 

        print(f"Going to find analytics. Analysing {len(os.listdir(analytic_directory))} files")
        analysed_analytics = []
        data_components_ids = []
        for ficheiro in os.scandir(analytic_directory): 
            try: 
                with open(ficheiro, "r", encoding="utf-8") as f: 
                    data = json.load(f) 
                    objetos = data.get("objects", []) 
                    for obj in objetos: 
                        if obj.get("type") == "x-mitre-analytic":
                            obj_id = obj.get("id")
                            if obj_id in analytics and obj_id not in analysed_analytics:
                                log_sources = obj.get("x_mitre_log_source_references", [])
                                for log_source in log_sources:
                                    if log_source.get("x_mitre_data_component_ref") not in data_components_ids:
                                        if log_source.get("name") == "WinEventLog:Sysmon" or log_source.get("name") == "WinEventLog:Security":
                                            data_components_ids.append(log_source.get("x_mitre_data_component_ref"))
                                analysed_analytics.append(obj.get("id"))
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 

        for data_component_id in data_components_ids:
            try:
                with open(f"..\\enterprise-attack\\x-mitre-data-component\\{data_component_id}.json", "r", encoding="utf-8") as f:
                    data = json.load(f)
                for obj in data.get("objects", []):
                    if obj.get("type") == "x-mitre-data-component":
                        for log_source in obj.get("x_mitre_log_sources", []):
                            if log_source.get("name") in ("WinEventLog:Sysmon", "WinEventLog:Security"):
                                channel = log_source.get("channel") or ""
                                if channel.startswith("EventCode"):
                                    entries = data_components.setdefault(attack_pattern_name, [])
                                    if log_source not in entries:
                                        entries.append(log_source)
                                        print("added: ", channel)
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 
        print("data_components = ", data_components)
    return dedup(data_components)


# ======================================================================================

def get_Sysmon_Security_IDs(attack_patterns_ids, attack_patterns_names):
    res_sysmon = []
    res_security = {}
    
    analytic_data = attackPattern_to_dataComponents(attack_patterns_ids)
    
    i = 0
    l = len(analytic_data)
    for ap_id, entries in analytic_data.items():
        i+=1
        print(f"{i} / {l}")

        res_security[ap_id] = []
        
        for e in entries:
            if e.get("name") == "WinEventLog:Sysmon":
                eventCodes_string = e.get("channel")[10:]
                eventCodes = eventCodes_string.split(",")
                eventCodes_int = []
                for eventCode in sorted(eventCodes):
                    eventCodes_int.append(int(eventCode))
                res_sysmon.extend(eventCodes_int)

            if e.get("name") == "WinEventLog:Security":
                eventCodes_string = e.get("channel").replace("EventCode=", "")
                eventCodes = eventCodes_string.split(",")
                eventCodes_int = []
                for eventCode in sorted(eventCodes):
                    eventCodes_int.append(int(eventCode))
                res_security[ap_id] = res_security[ap_id] + eventCodes_int
        res_security[ap_id] = sorted(set(res_security[ap_id]))

    return sorted(set(res_sysmon)), res_security

# ========================================================================================================================================================================================================================================================================


HASH_ATTRIBUTES = {
    "md5", "sha1",  "sha256", "imphash"
}

FILE_ATTRIBUTES = {
    "filename", "filename-pattern", "pattern-in-file"
    "filename|md5", "filename|sha1", "filename|sha256", "filename|imphash"
}


NETWORK_ATTRIBUTES = {
    "ip-src", "ip-dst", "port",
    "domain", "hostname", "url",
}

REGISTRY_ATTRIBUTES = {
    "regkey", "regkey|value",
}

PIPE_ATTRIBUTES = {
    "named pipe",
}

MISP_SYSMON_MAPPING = {
    1: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    2: FILE_ATTRIBUTES,
    3: HASH_ATTRIBUTES | FILE_ATTRIBUTES | NETWORK_ATTRIBUTES,
    # 4 n/a
    5: FILE_ATTRIBUTES,
    6: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    7: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    8: FILE_ATTRIBUTES,
    9: FILE_ATTRIBUTES,
    10: FILE_ATTRIBUTES,
    11: FILE_ATTRIBUTES,
    12: FILE_ATTRIBUTES | REGISTRY_ATTRIBUTES,
    13: FILE_ATTRIBUTES | REGISTRY_ATTRIBUTES,
    14: FILE_ATTRIBUTES | REGISTRY_ATTRIBUTES,
    15: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    # 16 sysmon configuration update log
    17: FILE_ATTRIBUTES | PIPE_ATTRIBUTES,
    18: FILE_ATTRIBUTES | PIPE_ATTRIBUTES,
    #19 no correspondence
    #20 no correspondence
    #21 no correspondence
    22: FILE_ATTRIBUTES | NETWORK_ATTRIBUTES,
    23: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    24: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
    25: FILE_ATTRIBUTES,
    26: HASH_ATTRIBUTES | FILE_ATTRIBUTES,
}

HASH_PREFERENCE = ["SHA256", "SHA1", "MD5", "IMPHASH"]

def choose_hash_algorithm(hash_algorithms):
    # Pick a single hash algorithm from those the monitoring tool supports.
    supported = {h.upper() for h in hash_algorithms}
    for algorithm in HASH_PREFERENCE:
        if algorithm in supported:
            return algorithm
    return None  # no usable algorithm: hashes will be dropped


def select_iocs(ioc_dict, sysmon_id, chosen_hash_algorithm):
    relevant_attributes = MISP_SYSMON_MAPPING.get(sysmon_id, set())
    chosen = chosen_hash_algorithm.lower() if chosen_hash_algorithm else None
    res = []

    for ioc_type, iocs in ioc_dict.items():
        for ioc in iocs:
            selected_ioc = {
                attribute: value
                for attribute, value in ioc.items()
                if attribute in relevant_attributes
                and (attribute not in HASH_ATTRIBUTES or attribute == chosen)
            }
            if selected_ioc:
                res.append(selected_ioc)

    return res

# ========================================================================================================================================================================================================================================================================

def map_ids_to_subcategories(security_entry):
    
    with open(f"security_context\\eventIds.json", "r") as f:
        events = json.load(f)

    with open(f"security_context\\subcategories_guids.json", "r") as f:
        subcategories_guid = json.load(f)

    res = {}

    for ap_id, security_ids in security_entry.items():
        res[ap_id] = []
        for event in events:
            for security_id in security_ids:
                if security_id == event.get("id"):
                    if event.get("subcategory"):
                        if event.get("type"):
                            types = event.get("type").split(",")
                            subcategories = event.get("subcategory").split(",")
                            for s in subcategories:
                                res[ap_id].append({
                                    "id": security_id,
                                    "subcategory": s,
                                    "type": types,
                                    "summary": event.get("summary"),
                                    "GUID": subcategories_guid.get(s)
                                })

    with open(f"security_context\\res.json", "w") as f:
        json.dump(res, f)

    return res


# ========================================================================================================================================================================================================================================================================

def build_context_dict(ioc_extraction):
    # Build ioc and cve context that depend on external info not present in the report
    vulnerability_context, cves = create_vulnerability_context(ioc_extraction["cves"])
    print("vulnerability_context = ", vulnerability_context)
    print("cves = ", cves)

    attack_pattern_dict = ioc_extraction["attack_pattern_dict"]
    sysmon_ids, security_context_entry = get_Sysmon_Security_IDs(attack_pattern_dict["attack_patterns_ids"], attack_pattern_dict["attack_patterns_names"])

    context_dict = {}

    sysmon_ids = [0] + sysmon_ids

    security_categories = map_ids_to_subcategories(security_context_entry)
    
    for sysmon_id in sysmon_ids:
        print(" ====================================================")
        print(f"Getting context data for sysmon ID {sysmon_id}...\n")

        	# 2.2 Build attack pattern context (this one depends which sysmon event we are talking about)
        ap_context = create_attack_pattern_context(ioc_extraction["attack_pattern_dict"]["attack_patterns_ids"], sysmon_id, "Windows")

        hash_algorithm_to_consider = choose_hash_algorithm(ioc_extraction["hash_algorithms"])

        	# 2.3 Build the dictionary
        context_dict[sysmon_id] = {}
        context_dict[sysmon_id]["attack_pattern_context"] = ap_context
        context_dict[sysmon_id]["ioc_array"] = select_iocs(ioc_extraction["ioc_dict"], sysmon_id, hash_algorithm_to_consider)
        context_dict[sysmon_id]["vul_context"] = vulnerability_context
        context_dict[sysmon_id]["cves"] = cves
        context_dict[sysmon_id]["threat_description"] = ioc_extraction["threat_description"]
        if sysmon_id == 0:
            context_dict[sysmon_id]["security_ids"] = security_context_entry
            context_dict[sysmon_id]["security_categories"] = security_categories
        print(" ====================================================")

    context_dict["sysmon_hash_algorithms_to_consider"] = hash_algorithm_to_consider


    return context_dict

# ========================================================================================================================================================================================================================================================================

if __name__ == "__main__":
    #print(attackPattern_to_dataComponents(["attack-pattern--02c5abff-30bf-4703-ab92-1f6072fae939"]))
    #print(get_attack_pattern_name("attack-pattern--0042a9f5-f053-4769-b3ef-9ad018dfa298"))
    print(map_ids_to_subcategories({
            "T1033": [
                4688
            ],
            "T1218.011": [
                3033,
                3063,
                4688,
                5156,
                5157
            ],
            "T1056.001": [
                4656,
                4657,
                4663,
                4670
            ],
            "T1071.004": [
                5156,
                5157
            ],
            "T1543.003": [
                4656,
                4657,
                4663,
                4670,
                4688,
                4697
            ],
            "T1082": [
                4656,
                4657,
                4663,
                4670,
                4688
            ],
            "T1140": [
                4656,
                4663,
                4670,
                4688
            ],
            "T1036": [
                4688
            ],
            "T1021": [
                4624,
                4648,
                4688,
                5156,
                5157
            ],
            "T1112": [
                4656,
                4657,
                4663,
                4670,
                4688
            ],
            "T1016": [
                4688
            ],
            "T1547.001": [
                4656,
                4657,
                4663,
                4670,
                4688
            ],
            "T1027": [
                4688
            ],
            "T1012": [
                4656,
                4657,
                4663,
                4670,
                4688
            ],
            "T1059.003": [
                3033,
                3063,
                4688
            ],
            "T1070.004": [
                4656,
                4663,
                4670
            ],
            "T1134": [
                4624,
                4625,
                4634,
                4656,
                4663,
                4670,
                4672,
                4688,
                4739,
                4768,
                4769,
                4770,
                4771,
                4776,
                4778,
                4779,
                4800,
                4801,
                5136,
                5163
            ],
            "T1018": [
                4688,
                5156,
                5157
            ],
            "T1102.001": [
                5156,
                5157
            ]
        }))
