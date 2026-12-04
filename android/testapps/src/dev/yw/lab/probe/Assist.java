package dev.yw.lab.probe;

import android.service.voice.VoiceInteractionService;
import android.util.Log;

/**
 * The lab's assistant (emulator only; spec/15 §9.1, P0-15 emulator half; 2026-12-04 A5-6): made the assistant with
 * {@code cmd role add-role-holder android.app.role.ASSISTANT dev.yw.lab.probe}, it is handed the assist structure and the
 * screenshot of the screen in front when assist is asked ({@code input keyevent KEYCODE_ASSIST}); {@link AssistSessions}
 * logs what it got under the tag YwLab.
 */
public final class Assist extends VoiceInteractionService {
    @Override
    public void onReady() {
        super.onReady();
        Log.i(Probe.TAG, "assist ready");
    }
}
