package dev.yw.lab.probe;

import android.content.Intent;
import android.speech.RecognitionService;

/** The recognition service an assistant must name (emulator only; 2026-12-04 A5-6): does nothing. */
public final class Recog extends RecognitionService {
    @Override
    protected void onStartListening(Intent intent, Callback listener) {}

    @Override
    protected void onCancel(Callback listener) {}

    @Override
    protected void onStopListening(Callback listener) {}
}
