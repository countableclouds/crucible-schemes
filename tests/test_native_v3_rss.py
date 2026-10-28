"""Real collector regressions: launcher lifetime is not native-executable RSS."""
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

from crucible_schemes.native_v3 import native
from crucible_schemes import runners

ROOT=Path(__file__).resolve().parents[1]


class RSSParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.path=Path(cls.temp.name)
        source=cls.path/"parser.c"
        source.write_text('#include "rss.h"\nint main(void) { size_t n=99; '
                          'if(!ce_rss_from_status(stdin,&n)) return 70; '
                          'printf("%zu\\n",n); return 0; }\n')
        cls.binary=cls.path/"parser"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-I",str(native.HERE),str(source),"-o",str(cls.binary)],check=True,capture_output=True)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def parse(self,text):
        return subprocess.run([self.binary],input=text,text=True,capture_output=True)

    def test_strict_kibibytes_and_unrelated_long_fields(self):
        result=self.parse("Groups: "+"7 "*400+"\nVmHWM:\t 1234 kB\nVmRSS: 20 kB\n")
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout,"1263616\n")

    def test_unavailable_malformed_duplicate_or_overflow_fails_without_number(self):
        for text in ("", "VmRSS: 12 kB\n", "VmHWM: 0 kB\n", "VmHWM: -1 kB\n",
                     "VmHWM: +1 kB\n", "VmHWM: 1 MB\n", "VmHWM: 1 kB extra\n",
                     "VmHWM: 1kB\n", "VmHWM:1 kB\n", "VmHWM: 1 kB",
                     "VmHWM: 1 kB\nVmHWM: 2 kB\n", "VmHWM: "+"9"*300+" kB\n",
                     "VmHWM: 18446744073709551616 kB\n", "VmHWM: 18446744073709551615 kB\n"):
            with self.subTest(text=text[:60]):
                result=self.parse(text)
                self.assertEqual(result.returncode,70)
                self.assertEqual(result.stdout,"")

    def test_v2_ancestor_bytes_and_sampling_are_preserved(self):
        ancestry=json.loads((native.HERE/"ANCESTRY.json").read_text())
        for item in ancestry["ancestor_files"]:
            self.assertEqual(hashlib.sha256((ROOT/ancestry["ancestor_directory"]/item["path"]).read_bytes()).hexdigest(),item["sha256"])
        old=runners.kit("serialized-native-honest-v2")[1]
        self.assertEqual(native.sampling(),old.sampling())
        self.assertIn("rss.h",{x["path"] for x in native.source_inventory()})
        self.assertIs(runners.kit("serialized-native-honest-v3")[1],native)


@unittest.skipUnless(platform.system()=="Linux","Linux current-mm regression; executed by Ubuntu CI")
class LinuxCurrentExecutableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.path=Path(cls.temp.name)
        source=cls.path/"peak.c"
        # mmap/munmap forces resident pages to be released before the observation;
        # volatile stores ensure the controlled allocation is actually touched.
        source.write_text(r'''
#define _DEFAULT_SOURCE
#include "rss.h"
#include <stdlib.h>
#include <sys/mman.h>
int main(int argc,char **argv) {
    (void)argv;
    if(argc>1) {
        size_t n=64*1024*1024;
        volatile unsigned char *p=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if(p==MAP_FAILED) return 71;
        for(size_t i=0;i<n;i+=4096) p[i]=1;
        if(munmap((void *)p,n)) return 72;
    }
    size_t peak; struct rusage r;
    if(!ce_process_peak_rss(&peak) || getrusage(RUSAGE_SELF,&r)) return 70;
    printf("{\"vmhwm\":%zu,\"getrusage\":%lu}\n",peak,(unsigned long)r.ru_maxrss*1024);
    return 0;
}
''')
        cls.binary=cls.path/"peak"
        subprocess.run(["cc","-std=c11","-O3","-Wall","-Wextra","-Werror","-I",str(native.HERE),str(source),"-o",str(cls.binary)],check=True,capture_output=True)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def launched(self,parent_mb,allocate=False):
        launcher="""import json,subprocess,sys
held=bytearray(int(sys.argv[1])*1024*1024)
for i in range(0,len(held),4096):held[i]=1
p=subprocess.run(sys.argv[2:],cwd='/',env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,text=True,check=True)
print(p.stdout,end='')
"""
        command=[sys.executable,"-c",launcher,str(parent_mb),str(self.binary)]
        if allocate:command.append("allocate-and-free")
        return json.loads(subprocess.check_output(command,text=True))

    def test_preexec_launcher_does_not_define_native_peak(self):
        small=self.launched(0);large=self.launched(128)
        self.assertGreaterEqual(large["getrusage"],128*1024*1024)
        self.assertLess(large["vmhwm"],16*1024*1024)
        self.assertLess(abs(large["vmhwm"]-small["vmhwm"]),8*1024*1024)
        self.assertGreater(large["getrusage"],large["vmhwm"]+100*1024*1024)

    def test_native_peak_survives_free_even_with_larger_launcher(self):
        large=self.launched(128,allocate=True)
        self.assertGreaterEqual(large["vmhwm"],60*1024*1024)
        self.assertLess(large["vmhwm"],96*1024*1024)
        self.assertGreater(large["getrusage"],large["vmhwm"]+32*1024*1024)


if __name__=="__main__":unittest.main()
