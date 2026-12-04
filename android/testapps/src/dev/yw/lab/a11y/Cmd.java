package dev.yw.lab.a11y;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * The commands of {@link LabService} (emulator only, 2026-11-28 A5-1): {@code am broadcast -f 32 -n
 * <package>/dev.yw.lab.a11y.Cmd --es do cover|tap|dump|click|settext|poke|off [--ei x X --ei y Y --ei ms MS --ei top T --ei height H
 * --ei index N --es text T --es only T --es skip T]}. 2026-11-29 A5-1 review: {@code settext}, the lab's one-step fill of a
 * plain edit. 2026-12-04 A5-6: {@code poke}, every action on every wallet node.
 */
public final class Cmd extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        LabService service = LabService.live;
        String what = intent.getStringExtra("do");
        if (service == null) {
            Log.i(LabService.TAG, "a11y not connected (" + what + ")");
            return;
        }
        if ("cover".equals(what)) {
            service.cover(intent.getIntExtra("top", 0), intent.getIntExtra("height", 600));
        } else if ("tap".equals(what)) {
            service.tap(intent.getIntExtra("x", 0), intent.getIntExtra("y", 0), intent.getIntExtra("ms", 60));
        } else if ("dump".equals(what)) {
            service.dump(false);
        } else if ("click".equals(what)) {
            service.dump(true);
        } else if ("poke".equals(what)) {
            service.poke(intent.getStringExtra("only"), intent.getStringExtra("skip"));
        } else if ("settext".equals(what)) {
            service.setText(intent.getIntExtra("index", -1), intent.getStringExtra("text"));
        } else {
            service.off();
        }
    }
}
