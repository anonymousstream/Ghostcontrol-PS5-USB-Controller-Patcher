/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * StadiaCast is one receiver. Start and stop are the actions.
 *
 * The ports, the controller limit and the deadzone are fixed defaults the
 * service documents. No live source carries them yet, and Row::value is never
 * rendered by the shell, so each one is an action row whose reader states the
 * default and how STADIACAST_SET changes it -- never a placeholder dressed up
 * as a measured reading.
 */
#include "screens.hpp"

namespace ghostcontrol
{

Section build_screen_stadiacast()
{
    return {"StadiaCast", "Use a Stadia controller on this console over your local network",
            {
                {.label="StadiaCast status", .value="-",
                 .note="Running state, bound ports and connected controllers.",
                 .state=RowState::action,
                 .detail={"Open the StadiaCast page from the service view to see live state.",
                          "The receiver runs only while the service runs.",
                          "This screen starts and stops it, but reads no state back yet."}},
                {.label="Start StadiaCast", .value="",
                 .note="Start the receiver and remember it should start with the service.",
                 .state=RowState::action, .command="STADIACAST_START",
                 .command_timeout_ms=15000},
                {.label="Stop StadiaCast", .value="",
                 .note="Stop the receiver and remember it should stay off.",
                 .state=RowState::action, .command="STADIACAST_STOP",
                 .command_timeout_ms=15000},
                {.label="HTTP port", .value="80",
                 .note="Captive/health responder only. Change with STADIACAST_SET http_port=<n>.",
                 .state=RowState::action,
                 .detail={"Default 80. It answers capture and health checks only.",
                          "Game traffic never uses this port."}},
                {.label="HTTPS port", .value="443",
                 .note="Controller signaling and discovery. TLS 1.2 only.",
                 .state=RowState::action,
                 .detail={"Default 443. The controller finds and talks to the receiver here.",
                          "TLS 1.2 only; an older client cannot connect."}},
                {.label="NTP port", .value="123",
                 .note="Time service the controller checks during setup.",
                 .state=RowState::action,
                 .detail={"Default 123. The controller checks the clock here while it sets up.",
                          "A wrong console clock makes that check fail."}},
                {.label="UDP base port", .value="40000",
                 .note="Each controller uses base+2n and base+2n+1.",
                 .state=RowState::action,
                 .detail={"Default 40000. Controller n takes 40000+2n and 40000+2n+1.",
                          "Four controllers use eight consecutive ports."}},
                {.label="Controller limit", .value="4",
                 .note="At most four controllers; one display.",
                 .state=RowState::action,
                 .detail={"Four controllers can connect at once, all on the one display.",
                          "A fifth controller waits until a slot frees up."}},
                {.label="Deadzone", .value="10",
                 .note="Stick deadzone radius, 0-120. Change with STADIACAST_SET deadzone=<n>.",
                 .state=RowState::action,
                 .detail={"Default 10 on a 0-120 scale. It applies to every stick.",
                          "Change it with STADIACAST_SET deadzone=<n>."}},
                {.label="Rumble", .value="-",
                 .note="Sends vibration to the controller when the game asks for it.",
                 .state=RowState::action,
                 .detail={"Rumble follows the game's own request; there is no strength setting.",
                          "Only input and rumble cross the network. Audio does not."}},
                {.label="StadiaCast help", .value="",
                 .note="What this receiver does and what it needs.",
                 .state=RowState::action,
                 .detail={"StadiaCast lets a Stadia controller connect to this console over Wi-Fi.",
                          "The controller must be on the same network as this console.",
                          "Only input and rumble travel over the network; audio does not.",
                          "The receiver runs only while this service runs.",
                          "Changing ports requires stopping and starting the receiver."}},
            }};
}

} // namespace ghostcontrol
