<?php

function handle()
{
    $v = $_POST['v'];
    include('pages/' . $v . '.php');
}
