<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function update(Request $request)
    {
        Order::where('id', $request->id)->update($request->all());
        return response()->json(['ok' => true]);
    }

    public function back(Request $request)
    {
        return redirect($request->query('next'));
    }
}
