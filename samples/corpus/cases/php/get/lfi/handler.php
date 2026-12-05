<?php

function handle()
{
    $v = $_GET['v'];
    include('pages/' . $v . '.php');
}
