# WPA 的 UAF 与 taint client

`wpa -alias-client=uaf` 检查释放后可达的内存访问。 `wpa -alias-client=taint` 检查显式数据依赖产生的 source–sink 路径。两者都支持从 bitcode 启动或从完整快照回放。实现、可选 CUDA 后端和两种论文对照均位于本仓库。SVF 原有的 points-to 导出选项仍可独立使用。

## 构建

以下命令适用于迁移机器上的 LLVM 16 和 Z3，需使用 CMake 3.23 或以上版本。示例启用所有后端。省略两个 `SVF_CLIENT_*` 选项和 CUDA 参数可构建纯 CPU 版本。GPU 架构值 120 对应本次实验使用的 Blackwell 设备。

本机系统 CMake 为 3.22.1。已配置的 worktree 可先执行 `export PATH="$PWD/build/cmake-env/bin:$PATH"`。在新检出中可用以下命令建立同版本的私有构建环境。

```bash
python3 -m venv build/cmake-env
build/cmake-env/bin/python -m pip install cmake==3.31.10
export PATH="$PWD/build/cmake-env/bin:$PATH"
```

```bash
cmake -S . -B Release-build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DSVF_ENABLE_ASSERTIONS=ON \
  -DLLVM_DIR=/data/gzn-data/llvm-16.0.4.obj/lib/cmake/llvm \
  -DZ3_DIR=/data/gzn-data/z3.obj \
  -DCMAKE_C_COMPILER=/data/gzn-data/llvm-16.0.4.obj/bin/clang \
  -DCMAKE_CXX_COMPILER=/data/gzn-data/llvm-16.0.4.obj/bin/clang++ \
  -DSVF_CLIENT_CUDA=ON -DCMAKE_CUDA_COMPILER=/usr/local/cuda/bin/nvcc \
  -DCMAKE_CUDA_ARCHITECTURES=120 -DSVF_CLIENT_BASELINES=ON
cmake --build Release-build --target wpa -j16
```

## 运行

```bash
wpa=Release-build/bin/wpa
"$wpa" -ander -alias-client=uaf -client-report=uaf.jsonl program.bc
"$wpa" -ander -alias-client=uaf -client-backend=svf -client-report=uaf-svf.jsonl program.bc
"$wpa" -ander -alias-client=taint -client-backend=cuda -client-device=0 \
  -client-report=taint.jsonl program.bc

"$wpa" -ander -client-save=program.snapshot program.bc
"$wpa" -client-load=program.snapshot -alias-client=uaf -client-backend=cuda \
  -client-tile=1048576 -client-report=uaf-replay.jsonl
"$wpa" -client-load=program.snapshot -alias-client=taint -client-backend=pestrie \
  -client-index-cache=baseline-indexes -client-report=taint-pestrie.jsonl
```

从 bitcode 启动时选择一种 PTA，例如 `-ander` 或 `-vfspta`。快照包含规范化对象池、分组范围、SVF NodeID 映射、控制流、值依赖、事件、API 模型结果和位置。保存采用同目录临时文件和原子替换。回放从该文件恢复完整输入，可在独立进程或另一台有相同后端的机器上运行。

### 一次 VFS 分析导出两份 PTA 结果

VFS 初始化时会运行 Andersen。下面的第一条命令先将这次 Andersen 的结果写入 `program.ander.pts`，再将用于 UAF 和 taint 的 VFS 结果写入 `program.vfs.pts`。两种 PTA 使用同一套文本读写逻辑：每个节点一行，列出完整的最终指向集，包括空集，字段元数据也采用相同布局。比较端到端时间时，请用新版 `-write-vfs` 重新导出先前的 VFS 文件。两个文件都只保存 PTA 数据。后两条命令用同一份 bitcode 读回结果，再构建 client 模型。

```bash
"$wpa" -vfspta -write-ander=program.ander.pts -write-vfs=program.vfs.pts program.bc

"$wpa" -ander -read-ander=program.ander.pts -alias-client=uaf program.bc
"$wpa" -vfspta -read-ander=program.ander.pts -read-vfs=program.vfs.pts -alias-client=uaf program.bc
```

PTA 文件使用 SVF 的数值节点编号，请用相同 bitcode、相同构建版本和相同分析选项导出与读回。更新到固定外部函数克隆顺序的版本后，应重新导出旧的 `.pts`。VFS 读回两份文件时仍需构建 IR 并初始化分析。旧命令 `-vfspta -write-ander=FILE` 仍将最终的 VFS 结果保存到单个文件。

`cpu` 使用规范化集合求交，`cuda` 使用隐式三角索引。`bitmap` 使用 Bitmap 的预构建 alias matrix，`pestrie` 使用 Pestrie 的持久化索引。后两者调用随 WPA 一起构建的 indexer 和原始 `IQuery::IsAlias`，源码取自 `gpu4pta` 提交 `21d73b4` 的 `pestrie/src`，保留原文件头。默认在每次调用中构建并加载这两个索引。指定 `-client-index-cache` 可按规范化输入内容和实现版本复用已写入的索引。`baseline_index` 记录当次的构建或加载状态。

## 查询与分析语义

`svf` 是 live PTA 后端。它使用与其他后端相同的候选 NodeID 序列和答案块，对每个有效节点对调用当前 PTA 的 `alias(a, b)`。缺少 NodeID 的地址按 MayAlias 处理。该后端需要 bitcode 和一种 PTA（`-ander` 或 `-vfspta`），可直接用于正式计时。启用 `-client-verify` 才会另外遍历整个地址表进行校验。

C++ 入口 `Query::serve(pointers, consume)` 将每个连续区间的逻辑起点与只读布尔答案数组交给 `consume(base, answers)`。回调在下一块复用缓冲区前同步消费这段数据，所有后端使用同一接口。

- SVF 扩展 base 和字段不敏感对象后，相同的非空 points-to 集共用一个分组。已知空集有独立标记。black-hole 和缺失地址映射走保守的 MayAlias 规则。不同事件使用同一 NodeID 时，另行处理该节点的自查询。
- 程序按跨过程控制流的弱连通分量划分查询区域。UAF 提取释放参数与访问地址，taint 提取写入与读取地址。用对侧角色的对象并集筛掉不能参与任何相关边的地址。剩余候选按 NodeID 排序去重。每区独立枚举全部位置对。GPU 复用索引和答案缓冲区，按逻辑任务区间返回逐对答案。host 仅保留有相应读写或释放角色的别名关系。host 保留的关系和报告仍可能很大。
- 控制流从 LLVM 基本块和调用处分段构建，间接调用使用所选 PTA 的已解析 callee，普通调用连接入口和返回续点。循环和递归用图可达性处理。函数可从多个调用点进入，返回边在调用点之间合并。异常调用有保守旁路。分析覆盖模块中的函数体，报告表示上下文不敏感、路径不敏感的潜在关系。
- UAF 识别 `free`、`cfree`、已建模的 C++ delete 以及 `realloc` 的可能释放。访问来自 load、store、原子读改写和函数模型。每条结果要求实际访问在抽象控制流中位于释放之后，且地址别名。指针复制或 GEP 单独出现不会构成解引用。堆对象按 PTA 的抽象粒度处理，循环中不同运行时实例可能合并。
- Taint 为每个 source 传播独立标签，共用同一批别名关系。SSA 值、phi/select、运算、实参/形参及返回值建立有向依赖。污点从一次内存写入传到控制流上随后可达且地址可能重叠的读取。内存采用弱更新，源地址与目标地址不同的复制由摘要显式连接。
- 内存 source 包括 `read/pread/recv/recvfrom` 的缓冲区、`fread/fgets/gets` 的输出、`getenv` 返回的内容和 `scanf/fscanf` 的输出参数。字符输入 `getchar/getc/fgetc` 的返回值产生标量污点。每个 API 仅处理实现声明的参数角色，例如 `recvfrom` 当前处理数据缓冲区。复制覆盖 LLVM memcpy/memmove、常见 C 字符串复制、`strdup` 和 `sscanf` 的输入到输出。`memset` 将填充值写入目标内存。
- Sink 检查 `system/popen/execv/execve` 的命令或路径参数、`puts/fputs/write/send/fwrite` 的数据、`putchar` 的字符以及 `printf/fprintf` 的格式串和实参。嵌套的 `argv/envp` 内容、隐式控制流、线程交错、通用 sanitizer、内部可变参数展开和未知回调超出当前建模范围。
- 未建模外部调用用输入值和可读指针内容影响返回值及可写指针内容，参考调用的 LLVM 内存属性。`unknown_calls` 按 callee 记录静态调用次数。外部隐藏全局副作用及未知 API 自行产生的输入需要额外模型。因此零报告要结合模型覆盖范围解读。

## 报告与计时

`-client-report=FILE` 写 JSON Lines，位置包含函数名、函数内指令序号和操作码，有调试信息时附文件及行号。每个 taint 记录给出 `from`、`to` 和一条包含内存写入及读取依据的 `path`。每个 UAF 记录按释放点汇集所有命中的使用点，避免重复输出大量相同的路径前缀。`uses` 每项为 `[使用点ID, 位置, 路径末端索引]`，`blocks` 每项为 `[前驱索引, 块ID, 入口位置]`。从末端沿前驱反向追至 `-1`，倒序后加上释放点和使用点，即可还原一条抽象路径。UAF 的 `reports` 统计实际的释放点–使用点对数。

stderr 的 `CLIENT_METRICS` JSON 包含耗时、查询数、事件数及结果数。计时单位为秒。

| 字段 | 范围 |
| --- | --- |
| `client_s`，`live-pta` | 从 PTA 完成后的图和事件提取开始，包括索引、候选、分块查询、关系构建、传播和报告关闭 |
| `client_s`，`snapshot` | 从打开已保存的快照开始，包含加载、候选选择、查询、求解和报告。事件提取与 Cactus 索引构建已在快照准备时执行 |
| `total_s`、`ir_s`、`pta_s` | 从 WPA 启动后的入口到报告关闭，以及 IR 准备与指针分析用时。脚本另测子进程完整 wall time |
| `load_s`、`save_s`、`graph_candidates_s`、`index_s` | 快照加载与保存、图和候选准备、后端索引和设备初始化。单独保存快照时输出 `CLIENT_PREPARE` |
| `cuda_init_s` | 主机端调用 `cudaSetDevice` 的耗时，CUDA 12 及以上版本在这里初始化主上下文。该项已包含在 `index_s` 和 `client_s` 内，其他后端为 0 |
| `query_transfer_s`、`consume_s` | 批次提交及逐对查询和回传、host 消费。若开启逐对验证，验证也占用 CPU 时间 |
| `gpu_kernel_s`、`gpu_copy_s` | CUDA event 测得的 kernel 时间，以及上传数组和答案回传的 host 耗时。这些是前述阶段的子项 |
| `solve_s`、`report_s` | 传播、控制流见证构造，以及报告编码和写入。总时间还包含关闭文件、释放资源等开销 |
| `wpa_peak_rss_bytes`、`cuda_buffer_bytes` | Linux 的 WPA 进程峰值 RSS，以及查询后端所持设备缓冲区容量。CUDA context、驱动和 indexer 子进程有各自的内存开销 |

单独的 `-client-verify` 适用于正确性检查。从 bitcode 启动时，它对地址表内包括自查询在内的所有组合调用 SVF 原生 alias 以校验规范化。每次查询时它还比较选定后端的每一条答案。该开销可达二次规模。正式计时通过比较输出文件的 SHA-256 核对结果。

## 验证与复跑

```bash
python3 tests/alias-clients/check.py --wpa Release-build/bin/wpa \
  --llvm-bin /data/gzn-data/llvm-16.0.4.obj/bin --backends cpu cuda bitmap pestrie
cmake --build Release-build --target client-gpu-tiles
Release-build/bin/client-gpu-tiles
python3 tests/alias-clients/benchmark.py program.bc --live-pta ander \
  --wpa Release-build/bin/wpa --backends cpu cuda bitmap pestrie --output live-runs
python3 tests/alias-clients/benchmark.py program.snapshot \
  --wpa Release-build/bin/wpa --output replay-runs --repeats 3
```

回归用例只编译为 bitcode 后进行静态分析。`client-gpu-tiles` 抽查超过 32 位任务编号的区间、换行边界、空集与未知集合、重复候选和驻留索引上的第二次查询。benchmark 脚本每个配置运行独立进程，轮换后端次序，将超时、失败和报告差异写入 `runs.jsonl`，保留各 client 一份相同报告及所有差异。结果目录须使用新路径，便于保留每次实验的完整记录。

## 批量端到端实验

对 `work/bc-in/` 中的 bitcode，先运行一次 `bash tests/export-pts.sh`，将 Andersen 和 VFS 结果导出到 `work/pta/`。随后可分别运行：

```bash
bash tests/run-uaf.sh
bash tests/run-taint.sh
```

每个脚本先跑完全部程序的 Andersen，再跑 VFS。脚本默认只运行 CPU 和 CUDA，各一轮。每个 client 的两种 PTA 数据写入同一个 `work/<client>-<时间戳>/results.csv`。自定义目录可设置 `BC_DIR` 和 `PTA_DIR`，其他实验参数可直接追加，例如 `bash tests/run-taint.sh --cuda-device 1 --repeats 3`。

同一个程序、PTA 和 client 的各轮在同一个 WPA 进程内共享 PTA，轮换后端顺序，每次独立构建 client 模型。每轮 CUDA 都在计时内创建主上下文并上传索引。释放查询资源、关闭报告并停止本轮计时后，WPA 调用 `cudaDeviceReset()` 销毁主上下文。重置耗时计入 `batch_wall_s`，不计入单轮的 `backend_s`、`client_s` 或 `total_s`。进程和驱动仍可能保留缓存，各轮初始化时间可能不同。

`tests/alias-clients/end_to_end.py` 接收一个只包含 `.bc` 文件的目录，默认运行 UAF 和 taint 两个 client 以及 `cpu`、`cuda`、`bitmap`、`pestrie` 四个后端。每次运行在项目根目录的 `work/<run-name>/` 下保存配置、实际命令、标准输出、标准错误、报告、PTA 文件、可选基线索引和 `results.csv`。CSV 同时记录 `client_s`、`total_s`、峰值 RSS、超时、退出状态、报告摘要和命令字符串。

`results.csv` 和 `commands.jsonl` 会在启动时写入表头或创建文件，每完成一个准备阶段或 client/backend 任务就立即刷新一条记录，长时间实验可以直接查看当前进度。

每个 `wpa` 子进程启动前，终端会打印完整命令并用分隔线包围，便于实时确认当前执行项。

默认 `--prepare` 对每个 bitcode 单独导出 PTA，文件保存在本轮的 `pta/` 目录。每个 client/backend 从同一份 bitcode 和 PTA 文件启动，重新构建自己的模型。UAF 使用控制流、释放和读写事件；taint 使用控制流、数据依赖、读写及 source/sink。显式使用 WPA 的 `-client-save` 仍生成可供两个 client 回放的完整模型。

`--pta ander` 只导出 Andersen。选择 `--pta vfspta` 或 `--pta both` 时只启动一次 VFS 来导出配套的 Andersen 和 VFS 文件；前者仅测量 VFS client，后者分别测量两种 PTA 的 client。准备失败时，脚本保留失败记录并跳过该 bitcode 的回放。使用 `--no-prepare` 可逐个配置从 bitcode 重新求解 PTA。

| 要测的阶段 | CSV 口径（秒） |
| --- | --- |
| 每个 bitcode 的一次性准备 | `prepare` 行的 `wall_s` 为整个导出进程用时。`ir_s` 为 IR 准备，`pta_export_s` 为各段文件写入，`pta_compute_s` 为 PTA 阶段扣除写文件，含初始化、求解与收尾。双导出时这行包含两个 PTA。 |
| 读回和初始化 | `mode=pta-readback` 的 client 行中，`pta_s` 为整个 PTA 恢复阶段，`pta_restore_s` 包含读文件、恢复 points-to 和相应调用图更新，剩余时间记录为 `pta_init_finalize_s`。`ir_s` 单列。 |
| 单轮 client | `client_s` 从选定 client 开始建模计到报告关闭，包括后端初始化、查询、求解和报告。批量模式的 `total_s` 为 `ir_s + pta_s + client_s`。 |
| 整个批次 | `batch_wall_s` 是整个 WPA 子进程的外部用时，覆盖 IR、PTA、所有后端和所有轮次，包括 CUDA 上下文重置。各 client 行共享这个值。 |


```bash
python3 tests/alias-clients/end_to_end.py build/bench-inputs \
  --wpa Release-build/bin/wpa \
  --no-prepare \
  --run-name e2e-live-only
```

```bash
python3 tests/alias-clients/end_to_end.py build/bench-inputs \
  --wpa Release-build/bin/wpa --pta ander \
  --backends cpu cuda bitmap pestrie \
  --repeats 1 --timeout-s 900 --memory-limit-gb 24
```

可以用 JSON 配置关闭任意后端或 client，并由命令行参数覆盖配置值：

```json
{
  "backends": ["cpu", "cuda"],
  "clients": ["uaf", "taint"],
  "pta": "ander",
  "repeats": 1,
  "timeout_s": 900,
  "memory_limit_gb": 24,
  "tile": 1048576,
  "cuda_device": 0,
  "reuse_index_cache": false
}
```

```bash
python3 tests/alias-clients/end_to_end.py build/bench-inputs \
  --config work/e2e.json
```

旧 JSON 配置中的 `svf` 会被跳过；至少需启用一个批量实验后端。内存限制使用 Linux `RLIMIT_AS`，设置为 0 表示不限制。Bitmap/Pestrie 的索引缓存默认关闭，开启 `reuse_index_cache` 后写入当前 run 目录。

跨设备复现实验时，需要准备相同版本的 `wpa` 可执行文件和 `.bc` 输入文件。`work/<run-name>/config.json` 可以作为配置模板，命令行中覆盖原设备路径，并使用新的 run name：

```bash
python3 tests/alias-clients/end_to_end.py /path/to/client-experiments \
  --config /path/to/old-work/e2e-smoke-20261128/config.json \
  --wpa Release-build/bin/wpa \
  --run-name e2e-device2-20261128
```

`work` 是输出目录，不需要预先复制旧的整个运行目录。若复制旧目录，必须改用新的 `--run-name`，避免覆盖已有结果。
