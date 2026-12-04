package dev.yw.lab.probe;

import android.graphics.Bitmap;
import android.os.Bundle;
import android.service.voice.VoiceInteractionSession;
import android.service.voice.VoiceInteractionSessionService;
import android.util.Log;

/**
 * The assistant's sessions (emulator only; 2026-12-04 A5-6): each logs the assist structure (every window's texts) and
 * the screenshot it was handed (null, or how much of it is lit; saved to the app's files folder), then hides.
 */
public final class AssistSessions extends VoiceInteractionSessionService {
    @Override
    public VoiceInteractionSession onNewSession(Bundle args) {
        return new Session(this);
    }

    static final class Session extends VoiceInteractionSession {
        private int seen;

        Session(AssistSessions service) {
            super(service);
        }

        @Override
        public void onHandleAssist(AssistState state) {
            Log.i(Probe.TAG, "assist structure index=" + state.getIndex() + " of " + state.getCount() + " focused="
                    + state.isFocused() + " " + Probe.structure(state.getAssistStructure()));
            done();
        }

        @Override
        public void onHandleScreenshot(Bitmap screenshot) {
            Log.i(Probe.TAG, "assist screenshot " + Probe.lit(screenshot) + " saved="
                    + Probe.save(screenshot, getContext().getExternalFilesDir(null), "assist-" + System.currentTimeMillis()));
            done();
        }

        private void done() {
            if (++seen >= 2) {
                hide();
            }
        }
    }
}
