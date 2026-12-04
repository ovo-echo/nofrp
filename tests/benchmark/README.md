# 基准测试

吞吐/时延/稳定性基准由集成套件执行，工具源码位于
`tests/integration/tools/bench.c`（随 `make` 构建）。

```bash
make tests/integration/tools/bench
sudo bash tests/integration/run-tests.sh
```

套件会依次执行：

1. TCP 请求/应答时延（2000 次，端口 7000）；
2. TCP 单流吞吐（100 MiB，端口 9000）；
3. UDP 突发（12000 × 1200 B，端口 9001）；
4. netem 模拟广域网（双向 20 ms 延迟 + 0.5% 丢包）下的 TCP/UDP；
5. 20 秒混合负载的 fd / RSS 稳定性。

原始输出保存在 `run/integration/bench_*.log` 与 `tests/results/*.out`，报告见
`docs/performance.md`。
