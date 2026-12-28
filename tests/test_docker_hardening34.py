import unittest
from mirage import sandbox as sb

def good():
    return ["docker","run","--pull","never","--name","mirage-tool-0123456789","--user","10001:10001","--init","--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=64m","--cap-drop","ALL","--security-opt","no-new-privileges","--security-opt","seccomp=/tmp/seccomp.json","--memory","256m","--memory-swap","256m","--cpus","1.0","--pids-limit","64","--ulimit","nofile=256:256","--ulimit","fsize=6291456:6291456","--network","none","--env-file","/tmp/mirage_env_ab12.env","-v","/tmp/tool:/tool:ro","-v","/tmp/home:/home/mirage:ro","-v","/tmp/out:/out:rw",sb.IMAGE_NAME,"/tool/tool.py","/out/events.jsonl"]
PIN=dict(expected_seccomp="/tmp/seccomp.json",expected_network="none",expected_mounts={"/tool":"/tmp/tool","/home/mirage":"/tmp/home","/out":"/tmp/out"},expected_env_file="/tmp/mirage_env_ab12.env")
class DockerHardening34Tests(unittest.TestCase):
    def test_validator_requires_pinned_image_pull_ulimits_swap_seccomp(self):
        sb._validate_docker_cmd(good(),**PIN)
        for mutate in [
            lambda c: c.__setitem__(c.index(sb.IMAGE_NAME),"evil:latest"),
            lambda c: c.__setitem__(c.index("never"),"always"),
            lambda c: c.__delitem__(slice(c.index("--memory-swap"),c.index("--memory-swap")+2)),
            lambda c: c.__delitem__(slice(c.index("--ulimit"),c.index("--ulimit")+2)),
        ]:
            cmd=good(); mutate(cmd)
            with self.assertRaises(PermissionError): sb._validate_docker_cmd(cmd,**PIN)
        with self.assertRaises(PermissionError):
            sb._validate_docker_cmd(good(),**{**PIN,"expected_seccomp":None})
    def test_image_name_pinned(self):
        self.assertFalse(sb.IMAGE_NAME.endswith(":latest"))
if __name__=="__main__": unittest.main()
