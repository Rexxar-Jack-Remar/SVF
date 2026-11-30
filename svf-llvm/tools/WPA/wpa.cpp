//===- wpa.cpp -- Whole program analysis -------------------------------------//
//
//                     SVF: Static Value-Flow Analysis
//
// Copyright (C) <2013-2017>  <Yulei Sui>
//

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.

// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.
//
//===-----------------------------------------------------------------------===//

/*
 // Whole Program Pointer Analysis
 //
 // Author: Yulei Sui,
 */

#include "SVF-LLVM/LLVMUtil.h"
#include "SVF-LLVM/SVFIRBuilder.h"
#include "WPA/WPAPass.h"
#include "WPA/VersionedFlowSensitive.h"
#include "Util/CommandLine.h"
#include "Util/Options.h"
#include "SVFIR/SVFFileSystem.h"
#include "clients/Driver.h"
#include "MemoryModel/PTAFileTimer.h"
#include "llvm/Support/JSON.h"
#include <filesystem>
#ifdef __linux__
#include <sys/resource.h>
#endif


using namespace llvm;
using namespace std;
using namespace SVF;

static bool validateVFSFiles(const vector<string>& modules)
{
    const auto& readVFS = VersionedFlowSensitive::ReadVFS();
    const auto& writeVFS = VersionedFlowSensitive::WriteVFS();
    if (readVFS.empty() && writeVFS.empty())
        return true;
    if (!Options::PASelected(PointerAnalysis::VFS_WPA) || clients::replaying())
    {
        llvm::errs() << "-read-vfs and -write-vfs require a -vfspta run\n";
        return false;
    }
    if ((!readVFS.empty() && !writeVFS.empty()) ||
        (!Options::ReadAnder().empty() && !Options::WriteAnder().empty()))
    {
        llvm::errs() << "select either reading or writing for each PTA\n";
        return false;
    }
    vector<string> paths = modules;
    for (const auto& path : {Options::ReadAnder(), Options::WriteAnder(), readVFS, writeVFS})
    {
        if (path.empty())
            continue;
        for (const auto& prior : paths)
        {
            std::error_code ec;
            if (std::filesystem::weakly_canonical(std::filesystem::absolute(path)) ==
                std::filesystem::weakly_canonical(std::filesystem::absolute(prior)) ||
                std::filesystem::equivalent(prior, path, ec))
            {
                llvm::errs() << "Andersen, VFS and module paths must be distinct: " << path << '\n';
                return false;
            }
        }
        paths.push_back(path);
    }
    return true;
}

int main(int argc, char** argv)
{
    auto start = clients::Clock::now();
    auto moduleNameVec =
        OptionBase::parseOptions(argc, argv, "Whole Program Points-to Analysis",
                                 "[options] <input-bitcode...>");
    if (!validateVFSFiles(moduleNameVec))
        return 1;

    if (clients::requested())
    {
        clients::validate(moduleNameVec);
        if (clients::replaying())
        {
            clients::run(nullptr, start);
            return 0;
        }
        if (Options::ReadJson() || moduleNameVec.empty())
            clients::fail("live clients require LLVM bitcode");
        unsigned selected = 0;
        for (unsigned i = 0; i <= PointerAnalysis::Default_PTA; ++i)
            selected += Options::PASelected(static_cast<PointerAnalysis::PTATY>(i));
        if (selected != 1) clients::fail("select exactly one PTA for the client");
    }

    // Refers to content of a singleton unique_ptr<SVFIR> in SVFIR.
    SVFIR* pag;

    if (Options::ReadJson())
    {
        pag = SVFIRReader::read(moduleNameVec.front());
    }
    else
    {
        if (Options::WriteAnder() == "ir_annotator")
        {
            LLVMModuleSet::preProcessBCs(moduleNameVec);
        }

        SVFModule* svfModule = LLVMModuleSet::buildSVFModule(moduleNameVec);

        /// Build SVFIR
        SVFIRBuilder builder(svfModule);
        pag = builder.build();

    }

    auto ptaStart = clients::Clock::now();
    double irSeconds = clients::seconds(start);
    WPAPass wpa;
    wpa.runOnModule(pag);
    double ptaSeconds = clients::seconds(ptaStart);
    if (PTAFileTimer::writeSeconds || PTAFileTimer::restoreSeconds)
    {
        llvm::json::Object phases{{"ir_s", irSeconds}, {"pta_s", ptaSeconds},
                                  {"pta_export_s", PTAFileTimer::writeSeconds},
                                  {"pta_restore_s", PTAFileTimer::restoreSeconds}};
#ifdef __linux__
        struct rusage usage;
        if (!getrusage(RUSAGE_SELF, &usage))
            phases["wpa_peak_rss_bytes"] = int64_t(usage.ru_maxrss) * 1024;
#endif
        llvm::errs() << "PTA_FILE_METRICS "
                     << llvm::formatv("{0}", llvm::json::Value(std::move(phases))) << "\n";
    }

    if (clients::requested())
    {
        auto* pta = SVFUtil::dyn_cast<BVDataPTAImpl>(wpa.singleAnalysis());
        if (!pta) clients::fail("this client requires a bit-vector PTA");
        clients::run(pta, start, irSeconds, ptaSeconds);
    }

    LLVMModuleSet::releaseLLVMModuleSet();
    return 0;
}
