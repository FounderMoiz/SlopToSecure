using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/orders", (string status, ShopDb db) =>
    db.Orders.FromSqlRaw("SELECT * FROM Orders WHERE Status = '" + status + "'").ToList());

app.MapGet("/go", (string url) => Results.Redirect(url));

app.Run();
