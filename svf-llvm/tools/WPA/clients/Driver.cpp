#include "Driver.h"
#include "Query.h"
#ifdef SVF_CLIENT_CUDA
#    include "Cuda.h"
#endif
#include "Util/CommandLine.h"
#include "llvm/Support/JSON.h"
#ifdef __linux__
#    include <sys/resource.h>
#endif
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
namespace clients
{
namespace
{
Option<std::string> client("alias-client", "Post-PTA client: uaf or taint", "");
Option<std::string> backend(
    "client-backend",
    "Query backend: cpu, cuda, bitmap, pestrie or svf (live PTA only)", "cpu");
Option<std::string> backends(
    "client-backends", "Comma-separated query backends to run in one process",
    "");
Option<Id> repeats("client-repeats",
                   "Number of repeated multi-backend client rounds", 1);
Option<std::string> input("client-load", "Replay a complete client snapshot",
                          "");
Option<std::string> output("client-save",
                           "Write a reusable program and points-to snapshot",
                           "");
Option<std::string> reports(
    "client-report", "Write JSON Lines reports to this file (default stdout)",
    "");
Option<std::string> reportPrefix(
    "client-report-prefix",
    "Prefix for per-backend reports in multi-backend mode", "");
Option<Id> device("client-device", "CUDA device ordinal", 0);
Option<Id> tile("client-tile", "Maximum answers per query tile", 1048576);
Option<bool> verify(
    "client-verify",
    "Compare every backend answer with the normalized CPU intersection", false);

bool batching()
{
    return !backends().empty() || repeats() != 1 || !reportPrefix().empty();
}

std::vector<std::string> selectedBackends()
{
    if (!batching())
        return {backend()};

    std::vector<std::string> result;
    std::set<std::string> seen;
    std::istringstream stream(backends());
    std::string name;
    while (std::getline(stream, name, ','))
    {
        if (name.empty())
            fail("client-backends contains an empty backend");
        if (seen.insert(name).second)
            result.push_back(name);
    }
    if (result.empty())
        fail("select at least one client backend");
    return result;
}

void validateBackend(const std::string& name)
{
    if (name != "cpu" && name != "cuda" && name != "bitmap" &&
        name != "pestrie" && name != "svf")
        fail("unknown query backend: " + name);
    if (replaying() && name == "svf")
        fail("svf backend requires a live PTA; use bitcode instead of "
             "-client-load");
}

llvm::json::Object unknownCalls(const Model& model)
{
    llvm::json::Object result;
    for (const auto& [name, count] : model.unknownCalls)
        result[name] = int64_t(count);
    return result;
}

void addPeakMemory(llvm::json::Object& metrics)
{
#ifdef __linux__
    struct rusage usage;
    if (!getrusage(RUSAGE_SELF, &usage))
        metrics["wpa_peak_rss_bytes"] = int64_t(usage.ru_maxrss) * 1024;
#endif
}

void verifyModel(const Model& model, SVF::BVDataPTAImpl* pta)
{
    if (!pta || !verify())
        return;
    for (auto a = model.index.pointerGroup.begin();
         a != model.index.pointerGroup.end(); ++a)
        for (auto b = a; b != model.index.pointerGroup.end(); ++b)
        {
            bool native = nativeMayAlias(*pta, a->first, b->first);
            if (native != model.index.alias(a->second, b->second))
                fail("snapshot differs from SVF alias at nodes " +
                     std::to_string(a->first) + "," + std::to_string(b->first));
        }
}

std::string batchReport(unsigned repeat, const std::string& name)
{
    return reportPrefix() + "." + name + ".r" + std::to_string(repeat) +
           ".jsonl";
}
} // namespace
bool requested()
{
    return !client().empty() || !output().empty() || replaying();
}
bool replaying()
{
    return !input().empty();
}
void validate(const std::vector<std::string>& modules)
{
    if (client() != "uaf" && client() != "taint" &&
        !(client().empty() && !output().empty()))
        fail("select -alias-client=uaf or -alias-client=taint");
    if (!tile())
        fail("tile size must be positive");
    if (!repeats())
        fail("client-repeats must be positive");
    if (replaying() && (!modules.empty() || !output().empty()))
        fail("use one snapshot or bitcode input");
    for (const std::string& name : selectedBackends())
        validateBackend(name);
    if (batching() && client().empty())
        fail("multi-backend mode requires -alias-client");
    if (batching() && reportPrefix().empty())
        fail("multi-backend mode requires -client-report-prefix");
    if (batching() && !reports().empty())
        fail("use client-report-prefix instead of client-report in "
             "multi-backend mode");
    if (batching() && !output().empty())
        fail("client-save is not supported in multi-backend mode");
    std::vector<std::string> paths = modules;
    for (const auto& path : {input(), output(), reports()})
    {
        if (path.empty())
            continue;
        for (const auto& prior : paths)
            if (std::filesystem::weakly_canonical(path) ==
                std::filesystem::weakly_canonical(prior))
                fail("input, snapshot and report paths must be distinct");
        paths.push_back(path);
    }
}

void runBatch(SVF::BVDataPTAImpl* pta, Clock::time_point wholeStart,
              double irSeconds, double ptaSeconds,
              const std::vector<std::string>& names, double cudaDriverSeconds)
{
    const ModelKind kind =
        client() == "uaf" ? ModelKind::Uaf : ModelKind::Taint;
    uint64_t completed = 0;

    for (unsigned repeat = 1; repeat <= repeats(); ++repeat)
    {
        const size_t shift = (repeat - 1) % names.size();
        for (size_t position = 0; position < names.size(); ++position)
        {
            const std::string& name = names[(position + shift) % names.size()];
            const std::string report = batchReport(repeat, name);
            auto clientStart = Clock::now();
            auto modelStart = Clock::now();
            Times modelTimes;
            Model model =
                replaying() ? load(input()) : extract(*pta, kind, modelTimes);
            const double loading = replaying() ? seconds(modelStart) : 0;
            verifyModel(model, pta);
            const double modelSeconds = seconds(modelStart);

            auto backendStart = Clock::now();
            Times times;
            std::ofstream file(report);
            if (!file)
                fail("cannot open report " + report);
            analyze(model, pta, client() == "uaf", name, device(), tile(),
                    verify(), file, times);
            file.close();
            if (!file)
                fail("closing report failed");

            const double backendSeconds = seconds(backendStart);
            const double clientSeconds = seconds(clientStart);
#ifdef SVF_CLIENT_CUDA
            // analyze() has destroyed the query buffers. Charge context creation
            // to each run, but keep the reset outside the per-client timers.
            if (name == "cuda")
                resetCudaDevice();
#endif
            llvm::json::Object metrics{
                {"client", client()},
                {"backend", name},
                {"repeat", int64_t(repeat)},
                {"backend_position", int64_t(position + 1)},
                {"mode", replaying() ? "snapshot" : "live-pta"},
                {"report_path", report},
                {"baseline_index", times.baselineIndex},
                {"cuda_buffer_bytes", int64_t(times.deviceBytes)},
                {"model_s", modelSeconds},
                {"model_graph_s", modelTimes.graph},
                {"model_index_s", modelTimes.index},
                {"backend_s", backendSeconds},
                {"client_s", clientSeconds},
                {"total_s", irSeconds + ptaSeconds + clientSeconds},
                {"load_s", loading},
                {"ir_s", irSeconds},
                {"pta_s", ptaSeconds},
                {"save_s", 0.0},
                {"graph_candidates_s", times.graph},
                {"cuda_init_s", times.cudaInit},
                {"gpu_kernel_s", times.gpuKernel},
                {"gpu_copy_s", times.gpuCopy},
                {"index_s", times.index},
                {"query_transfer_s", times.query},
                {"consume_s", times.consume},
                {"solve_s", times.solve},
                {"report_s", times.report},
                {"candidates", int64_t(times.candidates)},
                {"pairs", int64_t(times.pairs)},
                {"hits", int64_t(times.hits)},
                {"tiles", int64_t(times.tiles)},
                {"reports", int64_t(times.reports)},
                {"frees", int64_t(model.frees.size())},
                {"reads", int64_t(model.reads.size())},
                {"writes", int64_t(model.writes.size())},
                {"sources", int64_t(model.sources.size())},
                {"sinks", int64_t(model.sinks.size())}};
            addPeakMemory(metrics);
            llvm::errs() << "CLIENT_METRICS "
                         << llvm::formatv("{0}",
                                          llvm::json::Value(std::move(metrics)))
                         << "\n";
            llvm::errs().flush();
            ++completed;
        }
    }

    llvm::json::Object batch{{"batch_wall_s", seconds(wholeStart)},
                             {"cuda_driver_init_s", cudaDriverSeconds},
                             {"ir_s", irSeconds},
                             {"pta_s", ptaSeconds},
                             {"client_runs", int64_t(completed)},
                             {"repeats", int64_t(repeats())}};
    addPeakMemory(batch);
    llvm::errs() << "CLIENT_BATCH_METRICS "
                 << llvm::formatv("{0}", llvm::json::Value(std::move(batch)))
                 << "\n";
}

void run(SVF::BVDataPTAImpl* pta, Clock::time_point wholeStart,
         double irSeconds, double ptaSeconds)
{
    const auto names = selectedBackends();
    double cudaDriverSeconds = 0;
#ifdef SVF_CLIENT_CUDA
    // Separate process-wide driver setup from the fresh context in each run.
    if (!client().empty() &&
        std::find(names.begin(), names.end(), "cuda") != names.end())
        cudaDriverSeconds = initializeCudaDriver();
#endif
    if (batching())
    {
        runBatch(pta, wholeStart, irSeconds, ptaSeconds, names, cudaDriverSeconds);
        return;
    }
    auto start = Clock::now();
    Times t;
    // Explicit client snapshots remain replayable by either checker.
    ModelKind kind = client() == "uaf" ? ModelKind::Uaf : ModelKind::Taint;
    if (!output().empty())
        kind = ModelKind::Both;
    Model m = replaying() ? load(input()) : extract(*pta, kind, t);
    double loading = replaying() ? seconds(start) : 0;
    verifyModel(m, pta);
    double writing = 0;
    if (!output().empty())
    {
        auto writeStart = Clock::now();
        save(m, output());
        writing = seconds(writeStart);
    }
    if (client().empty())
    {
        llvm::json::Object preparation{
            {"ir_s", irSeconds},  {"pta_s", ptaSeconds},
            {"graph_s", t.graph}, {"index_s", t.index},
            {"save_s", writing},  {"total_s", seconds(wholeStart)}};
        llvm::errs() << "CLIENT_PREPARE "
                     << llvm::formatv("{0}",
                                      llvm::json::Value(std::move(preparation)))
                     << "\n";
        return;
    }
    std::ofstream file;
    if (!reports().empty())
    {
        file.open(reports());
        if (!file)
            fail("cannot open report " + reports());
    }
    analyze(m, pta, client() == "uaf", backend(), device(), tile(), verify(),
            file.is_open() ? file : std::cout, t);
    if (file.is_open())
    {
        file.close();
        if (!file)
            fail("closing report failed");
    }
    double elapsed = seconds(start), total = seconds(wholeStart);
    llvm::json::Object metrics{{"client", client()},
                               {"backend", backend()},
                               {"mode", replaying() ? "snapshot" : "live-pta"},
                               {"baseline_index", t.baselineIndex},
                               {"cuda_buffer_bytes", int64_t(t.deviceBytes)},
                               {"client_s", elapsed},
                               {"total_s", total},
                               {"load_s", loading},
                               {"ir_s", irSeconds},
                               {"pta_s", ptaSeconds},
                               {"save_s", writing},
                               {"graph_candidates_s", t.graph},
                               {"cuda_driver_init_s", cudaDriverSeconds},
                               {"cuda_init_s", t.cudaInit},
                               {"gpu_kernel_s", t.gpuKernel},
                               {"gpu_copy_s", t.gpuCopy},
                               {"index_s", t.index},
                               {"query_transfer_s", t.query},
                               {"consume_s", t.consume},
                               {"solve_s", t.solve},
                               {"report_s", t.report},
                               {"candidates", int64_t(t.candidates)},
                               {"pairs", int64_t(t.pairs)},
                               {"hits", int64_t(t.hits)},
                               {"tiles", int64_t(t.tiles)},
                               {"reports", int64_t(t.reports)},
                               {"frees", int64_t(m.frees.size())},
                               {"reads", int64_t(m.reads.size())},
                               {"writes", int64_t(m.writes.size())},
                               {"sources", int64_t(m.sources.size())},
                               {"sinks", int64_t(m.sinks.size())},
                               {"unknown_calls", unknownCalls(m)}};
    addPeakMemory(metrics);
    llvm::errs() << "CLIENT_METRICS "
                 << llvm::formatv("{0}", llvm::json::Value(std::move(metrics)))
                 << "\n";
}
} // namespace clients
