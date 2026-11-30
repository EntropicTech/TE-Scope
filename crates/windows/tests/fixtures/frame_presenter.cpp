#include <windows.h>
#include <d3d11.h>
#include <wrl/client.h>
#include <algorithm>
#include <chrono>
#include <thread>
#include <cwchar>

using Microsoft::WRL::ComPtr;

static LRESULT CALLBACK handler(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(window, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR command, int show) {
    const bool slower = std::wcscmp(command, L"30") == 0;
    WNDCLASSW cls{};
    cls.lpfnWndProc = handler;
    cls.hInstance = instance;
    cls.lpszClassName = L"Optimizer Frame Verification";
    if (!RegisterClassW(&cls)) return 1;
    HWND window = CreateWindowW(cls.lpszClassName,
        slower ? L"DXGI 30 FPS fixture" : L"DXGI 60 FPS fixture",
        WS_OVERLAPPEDWINDOW, slower ? 590 : 30, 65, 360, 265,
        nullptr, nullptr, instance, nullptr);
    if (!window) return 2;
    DXGI_SWAP_CHAIN_DESC desc{};
    desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.BufferCount = 2;
    desc.OutputWindow = window;
    desc.Windowed = TRUE;
    desc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    ComPtr<IDXGISwapChain> swap;
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    if (FAILED(D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE,
         nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &desc, &swap, &device,
         nullptr, &context))) return 3;
    ComPtr<ID3D11Texture2D> buffer;
    ComPtr<ID3D11RenderTargetView> target;
    if (FAILED(swap->GetBuffer(0, IID_PPV_ARGS(&buffer))) ||
        FAILED(device->CreateRenderTargetView(buffer.Get(), nullptr, &target))) return 4;
    ShowWindow(window, show);
    using Clock = std::chrono::steady_clock;
    const auto duration = std::chrono::microseconds(slower ? 33333 : 16667);
    auto next = Clock::now();
    unsigned frame = 0;
    MSG msg;
    for (;;) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        const float wave = static_cast<float>(frame % 240) / 240.0f;
        const float color[] = {slower ? 0.3f : wave, slower ? wave : 0.2f, 0.19f, 1.0f};
        context->ClearRenderTargetView(target.Get(), color);
        swap->Present(0, 0);
        // The fast fixture deliberately inserts a hitch every 120 presents.
        const auto period = !slower && ++frame % 120 == 0 ? std::chrono::microseconds(100000) : duration;
        if (slower) ++frame;
        next = std::max(next + period, Clock::now());
        std::this_thread::sleep_until(next);
    }
}
