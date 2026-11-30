#pragma once

#include <chrono>

namespace SVF
{
// Accumulate file phases across the auxiliary Andersen and the selected PTA.
class PTAFileTimer
{
public:
    inline static double writeSeconds = 0;
    inline static double restoreSeconds = 0;

    explicit PTAFileTimer(double& total) : total(total) {}
    ~PTAFileTimer()
    {
        total += std::chrono::duration<double>(Clock::now() - start).count();
    }

private:
    using Clock = std::chrono::steady_clock;
    double& total;
    Clock::time_point start = Clock::now();
};
}
