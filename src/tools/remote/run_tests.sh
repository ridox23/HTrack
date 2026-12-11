set -Eeuo pipefail
cd /opt/hong/o6
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
printf 'stage=host_build\n'
make -j3 CC=gcc PYTHON=python3 out/queue_test out/profile_test out/ht_core_test out/rt_test \
     out/hong-agent out/hongctl out/tracer_selftest out/hook_target out/device_smoke 2>&1 | tail -25
printf 'stage=c_tests\n'
./out/queue_test
./out/profile_test
./out/ht_core_test
./out/rt_test
printf 'stage=tracer_selftest\n'
./out/tracer_selftest 2>&1 | tail -15
printf 'stage=python_tests\n'
python3 -B -m unittest discover -s tests 2>&1 | tail -6
printf 'stage=agent_demo\n'
python3 -B tests/agent_demo_test.py out/hong-agent 2>&1 | tail -6
printf 'stage=hongd_cli\n'
python3 -B tools/hongd.py plan examples/hongfrida_script.json | head -20
printf 'done\n'