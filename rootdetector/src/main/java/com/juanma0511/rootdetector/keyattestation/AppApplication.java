package com.juanma0511.rootdetector.keyattestation;

import android.content.Context;

/** Supplies the host context to the upstream parser without replacing its Application. */
public final class AppApplication {
    public static final String TAG = "kknd-KeyAttestation";
    public static volatile Context app;

    private AppApplication() {}

    public static void initialize(Context context) {
        Context application = context.getApplicationContext();
        app = application != null ? application : context;
    }
}
