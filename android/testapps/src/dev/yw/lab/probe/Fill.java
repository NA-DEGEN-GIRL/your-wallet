package dev.yw.lab.probe;

import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.util.Log;
import java.util.List;

/**
 * An autofill service for the emulator only (spec/15 §9.1, P0-15 emulator half; 2026-12-04 A5-6): made the autofill
 * service with {@code settings put secure autofill_service dev.yw.lab.probe/dev.yw.lab.probe.Fill}, it logs the structure
 * of every fill and save request (what of the wallet's windows reaches an autofill service) and fills nothing.
 */
public final class Fill extends AutofillService {
    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        FillContext last = contexts.isEmpty() ? null : contexts.get(contexts.size() - 1);
        Log.i(Probe.TAG, "autofill fill flags=" + request.getFlags() + " "
                + (last == null ? "no context" : Probe.structure(last.getStructure())));
        callback.onSuccess(null);
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        Log.i(Probe.TAG, "autofill save " + (contexts.isEmpty() ? "no context"
                : Probe.structure(contexts.get(contexts.size() - 1).getStructure())));
        callback.onSuccess();
    }
}
