def parse_sshd_config(config_path):
    with open(config_path,"r") as file:
        config = {}
        for line in file:
            line = line.strip()
            if line.startswith("#"):
                continue
            elif line == "":
                continue
            else:
                line = line.split()
                config[line[0].lower()] = line[1]
        return config

if __name__ == "__main__":
    print(parse_sshd_config("tests/fixtures/sshd_config"))

