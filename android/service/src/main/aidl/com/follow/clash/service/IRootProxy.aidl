package com.follow.clash.service;

import android.os.ParcelFileDescriptor;

interface IRootProxy {
    void start(String socketName, String optionsJson, in ParcelFileDescriptor commands, in ParcelFileDescriptor events) = 1;
    void startDaemon(String socketName) = 2;
    void destroy() = 16777114;
}
