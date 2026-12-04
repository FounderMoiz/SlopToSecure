<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function search(Request $request)
    {
        $q = $request->input('q');
        return DB::select("SELECT * FROM users WHERE name LIKE '%$q%'");
    }

    public function update(Request $request, User $user)
    {
        $user->update($request->all());
        return $user;
    }

    public function show(Request $request)
    {
        $page = $_GET['page'];
        include("pages/" . $page . ".php");
    }

    public function greet()
    {
        echo "Hello " . $_GET['name'];
    }
}
