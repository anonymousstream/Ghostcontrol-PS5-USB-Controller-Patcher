/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "task_screen.hpp"

namespace ghostcontrol {
namespace {

// Catalog indices are command identities, not the order or geometry of a page.
void stadiacast_tools(TaskPage &page, const Section &catalog)
{
    for (std::size_t i = 0; i < catalog.rows.size(); ++i) {
        if (!task_actionable(catalog.rows[i])) continue;
        bool primary = false;
        for (const auto &button : page.buttons)
            if (button.action == i) primary = true;
        if (!primary) page.more.push_back({i, catalog.rows[i].label});
    }
}

} // namespace

TaskPage stadiacast_task(const Section &catalog, const ServiceSnapshot::View &,
                         const TaskRead &)
{
    TaskPage page;
    page.scene = TaskScene::stadiacast;
    page.eyebrow = "StadiaCast";
    page.title = "Use a Stadia controller over your network.";
    page.lead = "The receiver speaks to controllers on the local network, and runs only while the service runs.";
    page.status = "Local network only";
    page.tone = TaskTone::quiet;
    page.detail = "Only input and rumble cross the network; audio does not. Changing a port needs the "
                  "receiver stopped and started again.";
    /* No live source feeds this page yet, so nothing here claims a connective
     * reading. These are the defaults the service documents. */
    page.facts = {
        {"HTTP / HTTPS port", "80 / 443 (defaults)"},
        {"Controller ports", "UDP 40000 upward, two per controller"},
        {"Controller limit", "Four at once, all on one display"},
    };
    page.items = {
        {"Start or stop from Tools", "Start StadiaCast and Stop StadiaCast open here; Square repeats this page anywhere it is open."},
        {"Open a port row", "Each port, the limit and the deadzone open with its default and how STADIACAST_SET changes it."},
    };
    task_button(page, catalog, "Start StadiaCast", "Start");
    task_button(page, catalog, "Stop StadiaCast", "Stop");
    stadiacast_tools(page, catalog);
    return page;
}

} // namespace ghostcontrol
