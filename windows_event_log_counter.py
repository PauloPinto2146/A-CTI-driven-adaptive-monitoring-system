import os
import json

def get_all_log_sources():
	dic = {}
	directory = 'enterprise-attack\\x-mitre-data-component'

	for entry in os.scandir(directory):  
	    if entry.is_file():
	        with open(entry.path, "r", encoding="utf-8") as f:
	        	res = json.load(f)
	        	objects = res.get("objects")
	        	for o in objects:
	        		if o.get("x_mitre_log_sources"):
			        	x_mitre_log_sources = o.get("x_mitre_log_sources")
			        	for log_source in x_mitre_log_sources:
			        		log_source_name = log_source.get("name")
			        		if log_source_name.startswith("WinEventLog"):
				        		if log_source_name not in dic:
				        			dic[log_source_name] = 1
				        		else:
				        			dic[log_source_name] = dic[log_source_name] + 1

	print(dic)

def cleanup(total_analytics):
    do_not_add_flag = False
    cleaned_res = []
    for t in total_analytics:
        for c in cleaned_res:
            if t.get("name") == c.get("name") and t.get("channel") == c.get("channel") and t.get("id") == c.get("id"):
                do_not_add_flag = True
        if not do_not_add_flag:
            cleaned_res.append(t)
        else:
            do_not_add_flag = False
    return cleaned_res

def get_analytics_from_attack_patterns(attack_pattern_external_ids):

    total_analytics = []

    attack_pattern_directory = 'enterprise-attack\\attack-pattern'
    rel_directory = 'enterprise-attack\\relationship'
    analytic_directory = 'enterprise-attack\\x-mitre-analytic'
    detection_strategy_directory = 'enterprise-attack\\x-mitre-detection-strategy'
    data_component_directory = 'enterprise-attack\\x-mitre-data-component'
    i = 1
    
    attack_pattern_ids = []
    for apei in attack_pattern_external_ids:
        for ficheiro in os.scandir(attack_pattern_directory): 
            try: 
                with open(ficheiro, "r", encoding="utf-8") as f: 
                    data = json.load(f) 
                    objs = data.get("objects", []) 
                    for obj in objs: 
                        if obj.get("type") == "attack-pattern": 
                            external_references = obj.get("external_references")
                            for er in external_references:
                                if er.get("external_id"):
                                    if er.get("external_id") == apei:
                                        print(f"Added {obj.get("id")}")
                                        attack_pattern_ids.append(obj.get("id"))
                                        break
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 

    for attack_pattern_id in attack_pattern_ids:
        print("==============================")
        print(f"Analysing {attack_pattern_id} ({i}/{len(attack_pattern_ids)})")
        print("==============================")
        i+=1
        found = False

        # Find "detects" relationships with the attack pattern 
        detections_strategies = [] 
        print(f"Going to find \"detects\" relationships. Analysing {len(os.listdir(rel_directory))} files")
        l = len(list(os.scandir(rel_directory)))
        for ficheiro in os.scandir(rel_directory): 
            i+=1
            print(f"{i}/{l}")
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
                                    if log_source.get("x_mitre_data_component_ref") not in total_analytics:
                                        if "WinEventLog" in log_source.get("name"):
                                            total_analytics.append({
                                                "name": log_source.get("name"),
                                                "channel": log_source.get("channel"),
                                                "id": log_source.get("x_mitre_data_component_ref")
                                            })
                                            print("added: ", log_source.get("channel"))
                                analysed_analytics.append(obj.get("id"))
            except Exception as e: 
                print(f"Erro ao processar {ficheiro}: {e}") 
    
    total_analytics = cleanup(total_analytics)

    print(total_analytics)

if __name__ == "__main__":
    
	get_analytics_from_attack_patterns([
            "T1033",
            "T1218.011",
            "T1543.003",
            "T1082",
            "T1140",
            "T1036",
            "T1021",
            "T1112",
            "T1016",
            "T1547.001",
            "T1027",
            "T1012",
            "T1134",
            "T1018"
        ])