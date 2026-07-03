namespace WebClientScanner
{
    static class Utils
    {
        private static readonly object _consoleLock = new object();

        static public void Success(string toPrint)
        {
            lock (_consoleLock)
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine(toPrint);
                Console.ResetColor();
            }
        }

        static public void Error(string toPrint)
        {
            lock (_consoleLock)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine(toPrint);
                Console.ResetColor();
            }
        }

        static public void Warning(string toPrint)
        {
            lock (_consoleLock)
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine(toPrint);
                Console.ResetColor();
            }
        }
    }
}
